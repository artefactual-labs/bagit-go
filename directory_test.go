package bagit_test

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"testing/fstest"

	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/unicode"
	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
)

func TestEncodedPayloadFilesystem(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bag")
	files := fstest.MapFS{
		"one":      {Data: []byte("first")},
		"two/file": {Data: []byte("second")},
		"empty":    {Mode: fs.ModeDir},
	}
	assert.NilError(t, bagit.Create(t.Context(), files, dir, bagit.CreateOptions{}))
	root, err := os.OpenRoot(dir)
	assert.NilError(t, err)
	t.Cleanup(func() { assert.NilError(t, root.Close()) })
	bag, err := bagit.OpenDirectory(root, bagit.DirectoryOptions{
		VerificationWorkers: 3,
		NameEncoding:        charmap.ISO8859_1,
	})
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	payload, err := bag.Payload()
	assert.NilError(t, err)
	assertPaths(t, payload, "empty", "one", "two", "two/file")
	subdir, err := fs.Sub(payload, "two")
	assert.NilError(t, err)
	assert.NilError(t, fstest.TestFS(subdir, "file"))
	info, err := fs.Lstat(payload, "two/file")
	assert.NilError(t, err)
	assert.Equal(t, info.Name(), "file")
	_, err = fs.Lstat(payload, "absent")
	assert.ErrorIs(t, err, fs.ErrNotExist)
	_, err = fs.ReadLink(payload, "absent")
	assert.ErrorIs(t, err, fs.ErrNotExist)
	_, err = fs.ReadLink(payload, "one")
	assert.Assert(t, err != nil)
	_, err = fs.ReadDir(payload, "one")
	assert.Assert(t, err != nil)
	_, err = fs.ReadDir(payload, "missing")
	assert.ErrorIs(t, err, fs.ErrNotExist)
	_, err = payload.Open("two/a\x00b")
	assert.ErrorIs(t, err, fs.ErrInvalid)
}

func TestEncodedDirectoryRejectsLinksDuringVerification(t *testing.T) {
	dir := t.TempDir()
	assert.NilError(t, os.CopyFS(dir, exampleBag()))
	if err := os.Symlink("hello.txt", filepath.Join(dir, "data", "link")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	root, err := os.OpenRoot(dir)
	assert.NilError(t, err)
	t.Cleanup(func() { assert.NilError(t, root.Close()) })
	bag, err := bagit.OpenDirectory(root, bagit.DirectoryOptions{NameEncoding: unicode.UTF8})
	assert.NilError(t, err)
	view, err := bag.Payload()
	assert.NilError(t, err)
	target, err := fs.ReadLink(view, "link")
	assert.NilError(t, err)
	assert.Equal(t, target, "hello.txt")
	assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrInvalidBag)
	assert.ErrorIs(t, bag.ExtractPayload(t.Context(), filepath.Join(t.TempDir(), "payload")), bagit.ErrInvalidBag)
}

func TestOpenDirectoryLifetime(t *testing.T) {
	_, err := bagit.OpenDirectory(nil, bagit.DirectoryOptions{})
	assert.ErrorIs(t, err, fs.ErrInvalid)
	dir := t.TempDir()
	assert.NilError(t, os.CopyFS(dir, exampleBag()))
	root, err := os.OpenRoot(dir)
	assert.NilError(t, err)
	t.Cleanup(func() { _ = root.Close() })
	bag, err := bagit.OpenDirectory(root, bagit.DirectoryOptions{NameEncoding: charmap.ISO8859_1})
	assert.NilError(t, err)
	plain, err := bagit.OpenDirectory(root, bagit.DirectoryOptions{})
	assert.NilError(t, err)
	payload, err := bag.Payload()
	assert.NilError(t, err)
	file, err := payload.Open("hello.txt")
	assert.NilError(t, err)
	assert.NilError(t, file.Close())
	// Stat on a closed file can report a native invalid-handle error.
	info, err := file.Stat()
	assert.Assert(t, info == nil)
	pathErr, ok := errors.AsType[*fs.PathError](err)
	assert.Assert(t, ok)
	assert.Equal(t, filepath.Base(pathErr.Path), "hello.txt")
	assert.NilError(t, root.Close())
	_, err = payload.Open("hello.txt")
	assert.ErrorIs(t, err, fs.ErrClosed)
	_, err = fs.Lstat(payload, "hello.txt")
	assert.ErrorIs(t, err, fs.ErrClosed)
	assert.ErrorIs(t, bag.Verify(t.Context()), fs.ErrClosed)
	_, err = plain.Payload()
	assert.ErrorIs(t, err, fs.ErrClosed)
	_, err = plain.PathConflicts(t.Context())
	assert.ErrorIs(t, err, fs.ErrClosed)
	_, err = bagit.OpenDirectory(root, bagit.DirectoryOptions{NameEncoding: unicode.UTF8})
	assert.ErrorIs(t, err, fs.ErrClosed)
}

func TestOpenDirectoryRejectsLossyDecoding(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux raw filename bytes")
	}
	dir := t.TempDir()
	assert.NilError(t, os.CopyFS(dir, exampleBag()))
	assert.NilError(t, os.WriteFile(filepath.Join(dir, "data", "bad-\xff"), nil, 0o600))
	root, err := os.OpenRoot(dir)
	assert.NilError(t, err)
	t.Cleanup(func() { assert.NilError(t, root.Close()) })
	bag, err := bagit.OpenDirectory(root, bagit.DirectoryOptions{NameEncoding: unicode.UTF8})
	assert.NilError(t, err)
	assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrInvalidSourcePath)
}

func TestOpenDirectoryLegacyNames(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux raw filename bytes")
	}
	const (
		filename = "中文.txt"
		raw      = "\xd6\xd0\xce\xc4.txt"
		payload  = "hello"
	)
	root, err := os.OpenRoot(t.TempDir())
	assert.NilError(t, err)
	t.Cleanup(func() { assert.NilError(t, root.Close()) })
	assert.NilError(t, root.Mkdir("data", 0o700))
	assert.NilError(t, root.WriteFile("data/"+raw, []byte(payload), 0o600))
	assert.NilError(t, root.WriteFile("bagit.txt", []byte(declaration), 0o600))
	manifest := fmt.Appendf(nil, "%x data/%s\n", sha256.Sum256([]byte(payload)), filename)
	assert.NilError(t, root.WriteFile("manifest-sha256.txt", manifest, 0o600))
	assert.NilError(t, root.WriteFile("bag-info.txt", []byte("Payload-Oxum: 5.1\n"), 0o600))
	defaultBag, err := bagit.OpenDirectory(root, bagit.DirectoryOptions{})
	assert.NilError(t, err)
	assert.ErrorIs(t, defaultBag.Verify(t.Context()), bagit.ErrInvalidSourcePath)

	bag, err := bagit.OpenDirectory(root, bagit.DirectoryOptions{
		VerificationWorkers: 2,
		NameEncoding:        simplifiedchinese.GBK,
	})
	assert.NilError(t, err)
	assert.NilError(t, bag.CheckPayloadOxum(t.Context()))
	assert.NilError(t, bag.Verify(t.Context()))
	source, err := bag.Payload()
	assert.NilError(t, err)
	entries, err := fs.ReadDir(source, ".")
	assert.NilError(t, err)
	assert.Equal(t, len(entries), 1)
	assert.Equal(t, entries[0].Name(), filename)
	info, err := fs.Stat(source, filename)
	assert.NilError(t, err)
	assert.Equal(t, info.Name(), filename)
	file, err := source.Open(".")
	assert.NilError(t, err)
	directory := file.(fs.ReadDirFile)
	page, err := directory.ReadDir(1)
	assert.NilError(t, err)
	assert.Equal(t, page[0].Name(), filename)
	_, err = directory.ReadDir(1)
	assert.ErrorIs(t, err, io.EOF)
	assert.NilError(t, file.Close())
	output := filepath.Join(t.TempDir(), "extracted")
	assert.NilError(t, bag.Extract(t.Context(), output))
	data, err := os.ReadFile(filepath.Join(output, "data", filename))
	assert.NilError(t, err)
	assert.Equal(t, string(data), payload)
}

func TestOpenDirectoryPayloadPathError(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	assert.NilError(t, err)
	t.Cleanup(func() { assert.NilError(t, root.Close()) })
	assert.NilError(t, root.WriteFile("bagit.txt", []byte(declaration), 0o600))
	assert.NilError(t, root.Mkdir("data", 0o700))
	assert.NilError(t, root.WriteFile("data/file", nil, 0o600))

	bag, err := bagit.OpenDirectory(root, bagit.DirectoryOptions{NameEncoding: charmap.ISO8859_1})
	assert.NilError(t, err)
	payload, err := bag.Payload()
	assert.NilError(t, err)
	_, err = payload.Open("file/child")
	var pathErr *fs.PathError
	assert.Assert(t, errors.As(err, &pathErr))
	assert.Equal(t, pathErr.Op, "open")
	assert.Equal(t, pathErr.Path, "file/child")
}

func TestOpenDirectoryRejectsDecodedNameCollision(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux raw filename bytes")
	}
	root, err := os.OpenRoot(t.TempDir())
	assert.NilError(t, err)
	t.Cleanup(func() { assert.NilError(t, root.Close()) })
	assert.NilError(t, root.WriteFile("bagit.txt", []byte(declaration), 0o600))
	for _, name := range []string{"\x80.txt", "\xa2\xe3.txt"} {
		assert.NilError(t, root.WriteFile(name, nil, 0o600))
	}
	_, err = bagit.OpenDirectory(root, bagit.DirectoryOptions{NameEncoding: simplifiedchinese.GB18030})
	assert.ErrorIs(t, err, bagit.ErrAmbiguousPath)
}
