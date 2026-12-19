package bagit

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// A source walk can encounter its own output. OpenDirectory wraps the
// underlying file info when decoding filenames, so unwrap it for SameFile.
func isOutputDirectory(entry fs.DirEntry, output fs.FileInfo) (bool, error) {
	info, err := entry.Info()
	if err != nil {
		return false, err
	}
	if renamed, ok := info.(renamedInfo); ok {
		info = renamed.FileInfo
	}
	return os.SameFile(info, output), nil
}

// renameNew is used only in caller-private directories. Rename alone could
// replace another entry if the destination folds case or normalizes names.
func renameNew(root *os.Root, from, to string) error {
	if err := requireAbsent(root, to); err != nil {
		return err
	}
	return root.Rename(from, to)
}

func requireAbsent(root *os.Root, name string) error {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return destinationCollision(root, name, info)
}

func makeDirectory(root *os.Root, name string) error {
	return destinationError(root, name, root.Mkdir(name, 0o700))
}

func createFile(root *os.Root, name string) (*os.File, error) {
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	return file, destinationError(root, name, err)
}

func destinationError(root *os.Root, name string, err error) error {
	if err != nil {
		if info, statErr := root.Lstat(name); statErr == nil {
			return destinationCollision(root, name, info)
		}
	}
	return err
}

// Only scan siblings on failure. The filesystem decides which names collide.
func destinationCollision(root *os.Root, name string, info fs.FileInfo) error {
	dir, base := filepath.Split(name)
	entries, err := fs.ReadDir(root.FS(), filepath.ToSlash(filepath.Clean(dir)))
	if err == nil {
		for _, entry := range entries {
			if entry.Name() == base {
				break
			}
			if other, err := entry.Info(); err == nil && os.SameFile(info, other) {
				return problem(filepath.ToSlash(name), 0, errors.Join(fs.ErrExist, ErrAmbiguousPath),
					"destination resolves to existing entry %q", entry.Name())
			}
		}
	}
	return &fs.PathError{Op: "create", Path: name, Err: fs.ErrExist}
}
