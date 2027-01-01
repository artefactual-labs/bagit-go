package bagit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// CreateInPlace converts a caller-controlled directory to a bag. It moves the
// existing entries into data without copying payload bytes and hashes each
// file once by default. Set opts.VerifyPayload to reread and verify the
// payload before moving the finished bag into place. Supply TagFiles
// from a separate source because CreateInPlace reads them after the move.
// On failure it tries to restore the original directory. Keep the directory
// private during conversion. If recovery fails or the process is interrupted,
// preserve the .bagit-pack-* working directory until recovery is complete.
func CreateInPlace(ctx context.Context, directory string, opts CreateOptions) (err error) {
	if directory == "" {
		return &fs.PathError{Op: "pack", Path: directory, Err: fs.ErrInvalid}
	}
	plan, err := prepareCreation(opts)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if _, err := root.Lstat("bagit.txt"); err == nil {
		return &fs.PathError{Op: "pack", Path: filepath.Join(directory, "bagit.txt"), Err: fs.ErrExist}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	original, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp(directory, ".bagit-pack-")
	if err != nil {
		return err
	}
	move := packingMoves{root: root, work: filepath.Base(work)}
	defer func() {
		if err != nil {
			if rollbackErr := move.rollback(); rollbackErr != nil {
				err = errors.Join(err, fmt.Errorf("recovering %q from %q: %w", directory, work, rollbackErr))
				return
			}
			err = errors.Join(err, root.RemoveAll(move.work))
		}
	}()
	for _, entry := range original {
		if strings.HasPrefix(entry.Name(), ".bagit-pack-") {
			return &fs.PathError{Op: "pack", Path: filepath.Join(directory, entry.Name()), Err: fs.ErrExist}
		}
	}

	output, err := root.OpenRoot(move.work)
	if err != nil {
		return err
	}
	if err := buildInPlace(ctx, root, output, &move, original, plan); err != nil {
		return errors.Join(err, output.Close())
	}
	if err := output.Close(); err != nil {
		return err
	}
	return root.Remove(move.work)
}

type packingMoves struct {
	root      *os.Root
	work      string
	original  []string
	published []string
}

func (m *packingMoves) rollback() error {
	var err error
	for _, name := range slices.Backward(m.published) {
		err = errors.Join(err, renameNew(m.root, name, filepath.Join(m.work, name)))
	}
	for _, name := range slices.Backward(m.original) {
		err = errors.Join(err, renameNew(m.root, filepath.Join(m.work, "data", name), name))
	}
	return err
}

func buildInPlace(ctx context.Context, root, output *os.Root, moves *packingMoves, originals []fs.DirEntry, plan creationPlan) error {
	if err := output.Mkdir("data", 0o700); err != nil {
		return err
	}
	for _, entry := range originals {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := entry.Name()
		if err := renameNew(root, name, filepath.Join(moves.work, "data", name)); err != nil {
			return err
		}
		moves.original = append(moves.original, name)
	}
	payload, oxum, err := hashPayload(ctx, output.FS(), plan.payloadAlgorithms)
	if err != nil {
		return err
	}
	entries, err := plan.finish(ctx, output, payload, oxum)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := entry.Name()
		if err := renameNew(root, filepath.Join(moves.work, name), name); err != nil {
			return err
		}
		moves.published = append(moves.published, name)
	}
	return ctx.Err()
}

func hashPayload(ctx context.Context, source fs.FS, algorithms []string) (fileDigests, PayloadOxum, error) {
	digests := make(fileDigests)
	var oxum PayloadOxum
	copier := newChecksumCopier()
	err := fs.WalkDir(creationSource{source}, "data", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !fs.ValidPath(path) {
			return problem(path, 0, ErrInvalidSourcePath, "invalid source path")
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return problem(path, 0, ErrInvalidSourcePath, "expected a regular file")
		}
		sum, size, err := copier.hashFile(ctx, io.Discard, source, path, algorithms)
		if err != nil {
			return err
		}
		digests[path] = sum
		return oxum.addFile(path, size)
	})
	return digests, oxum, err
}
