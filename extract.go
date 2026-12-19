package bagit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Extract copies the complete bag to a new directory and verifies the copy.
// It preserves regular files and directory entries. Choose a destination
// outside the source tree. Some filesystems hide directory identities, so
// Extract cannot always detect overlap. Keep the source stable and the
// destination private until Extract succeeds.
func (b *Bag) Extract(ctx context.Context, destination string) error {
	return b.extract(ctx, destination, false)
}

// ExtractPayload copies only the contents of data to a new directory.
// It verifies payload bytes during the copy and verifies the source tag
// checksums. Choose a destination outside the payload tree. As with [Bag.Extract],
// keep the source stable and the destination private until the copy succeeds.
func (b *Bag) ExtractPayload(ctx context.Context, destination string) error {
	return b.extract(ctx, destination, true)
}

func (b *Bag) extract(ctx context.Context, destination string, payloadOnly bool) error {
	mode := readForInspection
	if payloadOnly {
		mode = readForVerification
	}
	result, err := b.check(ctx, mode, nil)
	if err != nil {
		return err
	}
	index := result.index
	err = newDirectory(destination, func(root *os.Root) error {
		output, err := root.Stat(".")
		if err != nil {
			return err
		}
		copier := newChecksumCopier()
		prefix := ""
		source := b.fsys
		if payloadOnly {
			prefix = "data/"
			source, err = b.Payload()
			if err != nil {
				return err
			}
		}
		err = fs.WalkDir(source, ".", func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if path == "." {
				return nil
			}
			name, err := localPath(path)
			if err != nil {
				return err
			}
			if entry.IsDir() {
				isDestination, err := isOutputDirectory(entry, output)
				if err != nil {
					return err
				}
				if isDestination {
					return problem(path, 0, ErrInvalidSourcePath, "extraction destination is inside the source")
				}
				return makeDirectory(root, name)
			}
			if !entry.Type().IsRegular() {
				return problem(path, 0, ErrInvalidBag, "expected a regular file")
			}
			var want []checksum
			if payloadOnly {
				var ok bool
				want, ok = index[prefix+path]
				if !ok {
					return problem(prefix+path, 0, ErrInvalidBag, "unlisted payload file")
				}
			}
			out, err := createFile(root, name)
			if err != nil {
				return err
			}
			copyErr := copier.copy(ctx, out, b.fsys, prefix+path, want)
			if err := errors.Join(copyErr, out.Close()); err != nil {
				return err
			}
			if payloadOnly {
				delete(index, prefix+path)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if payloadOnly {
			for path := range index {
				if strings.HasPrefix(path, prefix) {
					return problem(path, 0, ErrInvalidBag, "payload file disappeared during extraction")
				}
			}
			return result.verifyChecksums(ctx, b.fsys, b.opts.VerificationWorkers, nil)
		}
		copied := &Bag{fsys: root.FS(), opts: b.opts}
		return copied.Verify(ctx)
	})
	if err != nil {
		return fmt.Errorf("extracting to %q: %w", destination, err)
	}
	return nil
}

func localPath(path string) (string, error) {
	name, err := filepath.Localize(path)
	if err != nil || strings.ContainsRune(path, 0) {
		return "", problem(path, 0, ErrInvalidSourcePath, "cannot represent path at destination")
	}
	if runtime.GOOS == "windows" {
		if strings.ContainsAny(path, `<>"|?*`) || strings.ContainsFunc(path, func(r rune) bool { return r < ' ' }) {
			return "", problem(path, 0, ErrInvalidSourcePath, "cannot represent path at destination")
		}
		for element := range strings.SplitSeq(path, "/") {
			if strings.TrimRight(element, ". ") != element {
				return "", problem(path, 0, ErrInvalidSourcePath, "cannot represent path at destination")
			}
		}
	}
	return name, nil
}

// newDirectory reserves the name without replacing an existing entry and
// removes an incomplete output on failure.
func newDirectory(destination string, fill func(*os.Root) error) (err error) {
	if destination == "" {
		return &os.PathError{Op: "mkdir", Path: destination, Err: fs.ErrInvalid}
	}
	destination = filepath.Clean(destination)
	parent, err := os.OpenRoot(filepath.Dir(destination))
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	name := filepath.Base(destination)
	if err := parent.Mkdir(name, 0o700); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, parent.RemoveAll(name))
		}
	}()
	root, err := parent.OpenRoot(name)
	if err != nil {
		return err
	}
	return errors.Join(fill(root), root.Close())
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}
