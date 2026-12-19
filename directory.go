package bagit

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"golang.org/x/text/encoding"
)

// DirectoryOptions configures a directory-backed bag.
type DirectoryOptions struct {
	OpenOptions

	// NameEncoding decodes every stored name using the supplied encoding.
	// With no encoding supplied, the directory must expose UTF-8 names.
	NameEncoding encoding.Encoding
}

// OpenDirectory opens a directory bag through a caller-owned root. With an
// explicit encoding, it indexes the raw directory entries as they are accessed.
// Reopen the bag after changes to the source directory.
func OpenDirectory(root *os.Root, opts DirectoryOptions) (*Bag, error) {
	if root == nil {
		return nil, &fs.PathError{Op: "open", Path: ".", Err: fs.ErrInvalid}
	}
	if opts.NameEncoding == nil {
		return OpenWithOptions(root.FS(), opts.OpenOptions)
	}
	return OpenWithOptions(&encodedDirFS{root: root, codec: opts.NameEncoding}, opts.OpenOptions)
}

type encodedDirFS struct {
	root  *os.Root
	codec encoding.Encoding
	dirs  sync.Map // Raw directory path to *encodedDirectory.
}

type encodedDirectory struct {
	entries []fs.DirEntry
	raw     map[string]string
	decoded map[string]string
}

func (f *encodedDirFS) directory(rawPath string) (*encodedDirectory, error) {
	if dir, ok := f.dirs.Load(rawPath); ok {
		return dir.(*encodedDirectory), nil
	}
	file, err := f.root.Open(rawPath)
	if err != nil {
		return nil, pathErrorCause(err)
	}
	entries, err := file.ReadDir(-1)
	if err := errors.Join(pathErrorCause(err), pathErrorCause(file.Close())); err != nil {
		return nil, err
	}
	dir := &encodedDirectory{
		entries: make([]fs.DirEntry, 0, len(entries)),
		raw:     make(map[string]string, len(entries)),
		decoded: make(map[string]string, len(entries)),
	}
	for _, entry := range entries {
		name, err := decodeStoredName(entry.Name(), f.codec)
		if err != nil {
			return nil, err
		}
		if !fs.ValidPath(name) || name == "." || strings.ContainsAny(name, "/\x00") {
			return nil, problem(entry.Name(), 0, ErrInvalidSourcePath, "invalid decoded directory entry")
		}
		if other, ok := dir.raw[name]; ok {
			return nil, problem(name, 0, ErrAmbiguousPath, "directory entries %q and %q decode to the same name", other, entry.Name())
		}
		dir.raw[name] = entry.Name()
		dir.decoded[entry.Name()] = name
		dir.entries = append(dir.entries, renamedEntry{DirEntry: entry, name: name})
	}
	slices.SortFunc(dir.entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	index, _ := f.dirs.LoadOrStore(rawPath, dir)
	return index.(*encodedDirectory), nil
}

func (f *encodedDirFS) resolve(op, name string) (string, error) {
	if !fs.ValidPath(name) || strings.ContainsRune(name, 0) {
		return "", &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	rawPath := "."
	if name == "." {
		return rawPath, nil
	}
	for part := range strings.SplitSeq(name, "/") {
		dir, err := f.directory(rawPath)
		if err != nil {
			return "", &fs.PathError{Op: op, Path: name, Err: err}
		}
		raw, ok := dir.raw[part]
		if !ok {
			return "", &fs.PathError{Op: op, Path: name, Err: fs.ErrNotExist}
		}
		rawPath = filepath.Join(rawPath, raw)
	}
	return rawPath, nil
}

func (f *encodedDirFS) Open(name string) (fs.File, error) {
	rawPath, err := f.resolve("open", name)
	if err != nil {
		return nil, err
	}
	file, err := f.root.Open(rawPath)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: pathErrorCause(err)}
	}
	return &encodedFile{File: file, fsys: f, rawPath: rawPath, name: path.Base(name)}, nil
}

func (f *encodedDirFS) ReadDir(name string) ([]fs.DirEntry, error) {
	rawPath, err := f.resolve("readdir", name)
	if err != nil {
		return nil, err
	}
	dir, err := f.directory(rawPath)
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	return slices.Clone(dir.entries), nil
}

func (f *encodedDirFS) Lstat(name string) (fs.FileInfo, error) {
	rawPath, err := f.resolve("lstat", name)
	if err != nil {
		return nil, err
	}
	info, err := f.root.Lstat(rawPath)
	if err != nil {
		return nil, &fs.PathError{Op: "lstat", Path: name, Err: pathErrorCause(err)}
	}
	return renamedInfo{FileInfo: info, name: path.Base(name)}, nil
}

func (f *encodedDirFS) ReadLink(name string) (string, error) {
	rawPath, err := f.resolve("readlink", name)
	if err != nil {
		return "", err
	}
	target, err := f.root.Readlink(rawPath)
	if err != nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: pathErrorCause(err)}
	}
	return target, nil
}

func pathErrorCause(err error) error {
	if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
		return pathErr.Err
	}
	return err
}

type renamedEntry struct {
	fs.DirEntry
	name string
}

func (e renamedEntry) Name() string { return e.name }

func (e renamedEntry) Info() (fs.FileInfo, error) {
	info, err := e.DirEntry.Info()
	if err != nil {
		return nil, err
	}
	return renamedInfo{FileInfo: info, name: e.name}, nil
}

type renamedInfo struct {
	fs.FileInfo
	name string
}

func (i renamedInfo) Name() string { return i.name }

type encodedFile struct {
	*os.File
	fsys    *encodedDirFS
	rawPath string
	name    string
}

func (f *encodedFile) Stat() (fs.FileInfo, error) {
	info, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return renamedInfo{FileInfo: info, name: f.name}, nil
}

func (f *encodedFile) ReadDir(n int) ([]fs.DirEntry, error) {
	entries, readErr := f.File.ReadDir(n)
	if readErr != nil && readErr != io.EOF {
		return nil, readErr
	}
	dir, err := f.fsys.directory(f.rawPath)
	if err != nil {
		return nil, err
	}
	for i, entry := range entries {
		name, found := dir.decoded[entry.Name()]
		if !found {
			return nil, problem(entry.Name(), 0, ErrInvalidSourcePath, "directory changed after opening the bag")
		}
		entries[i] = renamedEntry{DirEntry: entry, name: name}
	}
	return entries, readErr
}
