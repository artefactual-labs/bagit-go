package bagit_test

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"testing/fstest"

	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/unicode/norm"
	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
)

func TestExtract(t *testing.T) {
	files := exampleBag()
	files["data/empty"] = &fstest.MapFile{Mode: fs.ModeDir}
	files["notes.txt"] = &fstest.MapFile{Data: []byte("Unlisted tag\r\n")}
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	assert.NilError(t, zw.AddFS(files))
	assert.NilError(t, zw.Close())
	zipped, err := zip.NewReader(bytes.NewReader(archive.Bytes()), int64(archive.Len()))
	assert.NilError(t, err)

	for name, source := range map[string]fs.FS{"directory tree": files, "ZIP": zipped} {
		t.Run(name, func(t *testing.T) {
			bag, err := bagit.Open(source)
			assert.NilError(t, err)
			tags, err := bag.TagFiles(t.Context())
			assert.NilError(t, err)
			assert.DeepEqual(t, tags, []string{
				"bag-info.txt", "bagit.txt", "manifest-sha256.txt", "manifest-sha512.txt", "notes.txt", "tagmanifest-sha256.txt",
			})
			destination := filepath.Join(t.TempDir(), "bag")
			assert.NilError(t, bag.Extract(t.Context(), destination))
			copy, err := bagit.Open(os.DirFS(destination))
			assert.NilError(t, err)
			assert.NilError(t, copy.Verify(t.Context()))
			notes, err := os.ReadFile(filepath.Join(destination, "notes.txt"))
			assert.NilError(t, err)
			assert.Equal(t, string(notes), "Unlisted tag\r\n")
			empty, err := os.ReadDir(filepath.Join(destination, "data", "empty"))
			assert.NilError(t, err)
			assert.Equal(t, len(empty), 0)
			assert.ErrorIs(t, bag.Extract(t.Context(), destination), fs.ErrExist)
			assert.NilError(t, copy.Verify(t.Context()))

			payload := filepath.Join(t.TempDir(), "payload")
			assert.NilError(t, bag.ExtractPayload(t.Context(), payload))
			content, err := os.ReadFile(filepath.Join(payload, "hello.txt"))
			assert.NilError(t, err)
			assert.Equal(t, string(content), "hello")
			_, err = os.Stat(filepath.Join(payload, "notes.txt"))
			assert.ErrorIs(t, err, fs.ErrNotExist)
		})
	}
}

func TestExtractRejectsNestedDestination(t *testing.T) {
	dir := t.TempDir()
	files := exampleBag()
	files["notes"] = &fstest.MapFile{Mode: fs.ModeDir}
	assert.NilError(t, os.CopyFS(dir, files))
	bag, err := bagit.Open(os.DirFS(dir))
	assert.NilError(t, err)
	root, err := os.OpenRoot(dir)
	assert.NilError(t, err)
	t.Cleanup(func() { assert.NilError(t, root.Close()) })
	encoded, err := bagit.OpenDirectory(root, bagit.DirectoryOptions{NameEncoding: unicode.UTF8})
	assert.NilError(t, err)

	for _, tc := range []struct {
		name, parent string
		extract      func(context.Context, string) error
	}{
		{"whole bag", dir, bag.Extract},
		{"payload", filepath.Join(dir, "data"), bag.ExtractPayload},
		{"encoded directory", filepath.Join(dir, "notes"), encoded.Extract},
	} {
		t.Run(tc.name, func(t *testing.T) {
			destination := filepath.Join(tc.parent, "copy")
			assert.ErrorIs(t, tc.extract(t.Context(), destination), bagit.ErrInvalidSourcePath)
			_, err := os.Lstat(destination)
			assert.ErrorIs(t, err, fs.ErrNotExist)
			assert.NilError(t, bag.Verify(t.Context()))
		})
	}
}

func TestExtractRemovesCorruptCopy(t *testing.T) {
	files := exampleBag()
	files["data/hello.txt"].Data = []byte("HELLO")
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	for name, extract := range map[string]func(context.Context, string) error{
		"whole bag": bag.Extract, "payload": bag.ExtractPayload,
	} {
		t.Run(name, func(t *testing.T) {
			destination := filepath.Join(t.TempDir(), "copy")
			var mismatch *bagit.ChecksumError
			assert.Assert(t, errors.As(extract(t.Context(), destination), &mismatch))
			assert.Equal(t, mismatch.Path, "data/hello.txt")
			_, err := os.Lstat(destination)
			assert.ErrorIs(t, err, fs.ErrNotExist)
			files["data/hello.txt"].Data = []byte("hello")
			assert.NilError(t, extract(t.Context(), destination))
			files["data/hello.txt"].Data = []byte("HELLO")
		})
	}
}

func TestExtractRejectsNonRegularEntries(t *testing.T) {
	files := exampleBag()
	files["link.txt"] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("bagit.txt")}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	destination := filepath.Join(t.TempDir(), "copy")
	assert.ErrorIs(t, bag.Extract(t.Context(), destination), bagit.ErrInvalidBag)
	_, err = os.Lstat(destination)
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

func TestExtractRejectsDestinationCaseCollision(t *testing.T) {
	dir := t.TempDir()
	assert.NilError(t, os.WriteFile(filepath.Join(dir, "probe"), nil, 0o600))
	if _, err := os.Stat(filepath.Join(dir, "PROBE")); errors.Is(err, fs.ErrNotExist) {
		t.Skip("destination filesystem is case-sensitive")
	} else {
		assert.NilError(t, err)
	}
	digest := sha256.Sum256(nil)
	files := fstest.MapFS{
		"bagit.txt":           {Data: []byte(declaration)},
		"manifest-sha256.txt": {Data: fmt.Appendf(nil, "%x data/hello.txt\n%x data/HELLO.txt\n", digest, digest)},
		"data/hello.txt":      {},
		"data/HELLO.txt":      {},
	}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	destination := filepath.Join(dir, "copy")
	assert.ErrorIs(t, bag.Extract(t.Context(), destination), fs.ErrExist)
	_, err = os.Lstat(destination)
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

func TestExtractRejectsUnrepresentableWindowsName(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("test requires Windows filename rules")
	}
	for _, entry := range []struct {
		name string
		path string
	}{
		{name: "trailing period", path: "notes."},
		{name: "trailing space in directory", path: "metadata /notes.txt"},
		{name: "DOS device name", path: "NUL"},
		{name: "alternate data stream", path: "notes.txt:stream"},
		{name: "backslash", path: `metadata\notes.txt`},
		{name: "wildcard", path: "notes?.txt"},
		{name: "control character", path: "notes\x01.txt"},
	} {
		t.Run(entry.name, func(t *testing.T) {
			files := exampleBag()
			files[entry.path] = &fstest.MapFile{Data: []byte("unlisted tag")}
			bag, err := bagit.Open(files)
			assert.NilError(t, err)
			destination := filepath.Join(t.TempDir(), "copy")
			assert.ErrorIs(t, bag.Extract(t.Context(), destination), bagit.ErrInvalidSourcePath)
			_, err = os.Lstat(destination)
			assert.ErrorIs(t, err, fs.ErrNotExist)
		})
	}
}

func TestExtractUnicodeNormalizationCollision(t *testing.T) {
	const composed = "école.txt"
	decomposed := norm.NFD.String(composed)
	dir := t.TempDir()
	assert.NilError(t, os.WriteFile(filepath.Join(dir, composed), nil, 0o600))
	_, probeErr := os.Stat(filepath.Join(dir, decomposed))

	const first, second = "first", "second"
	files := fstest.MapFS{
		"bagit.txt": {Data: []byte(declaration)},
		"manifest-sha256.txt": {Data: fmt.Appendf(nil, "%x data/%s\n%x data/%s\n",
			sha256.Sum256([]byte(first)), composed, sha256.Sum256([]byte(second)), decomposed)},
		"data/" + composed:   {Data: []byte(first)},
		"data/" + decomposed: {Data: []byte(second)},
	}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	destination := filepath.Join(dir, "copy")
	err = bag.ExtractPayload(t.Context(), destination)
	if errors.Is(probeErr, fs.ErrNotExist) {
		assert.NilError(t, err)
		for name, want := range map[string]string{composed: first, decomposed: second} {
			content, err := os.ReadFile(filepath.Join(destination, name))
			assert.NilError(t, err)
			assert.Equal(t, string(content), want)
		}
		return
	}
	assert.NilError(t, probeErr)
	assert.ErrorIs(t, err, fs.ErrExist)
	_, err = os.Lstat(destination)
	assert.ErrorIs(t, err, fs.ErrNotExist)
}

type observedFS struct {
	fs.FS
	mu     sync.Mutex
	reads  map[string]int
	active int
	peak   int
	read   func(string)
}

func (f *observedFS) Open(name string) (fs.File, error) {
	file, err := f.FS.Open(name)
	if err != nil {
		return file, err
	}
	if _, directory := file.(fs.ReadDirFile); directory {
		return file, nil
	}
	return &observedFile{File: file, source: f, name: name}, nil
}

type observedFile struct {
	fs.File
	source  *observedFS
	name    string
	reading bool
}

func (f *observedFile) Read(p []byte) (int, error) {
	if !f.reading {
		f.reading = true
		f.source.mu.Lock()
		if f.source.reads == nil {
			f.source.reads = make(map[string]int)
		}
		f.source.reads[f.name]++
		f.source.active++
		f.source.peak = max(f.source.peak, f.source.active)
		f.source.mu.Unlock()
		if f.source.read != nil {
			f.source.read(f.name)
		}
	}
	return f.File.Read(p)
}

func (f *observedFile) Close() error {
	if f.reading {
		f.source.mu.Lock()
		f.source.active--
		f.source.mu.Unlock()
	}
	return f.File.Close()
}

func TestValidationPayloadReads(t *testing.T) {
	files := exampleBag()
	files["fetch.txt"] = &fstest.MapFile{Data: []byte("https://example.org/hello.txt 5 data/hello.txt\n")}
	files["notes.txt"] = &fstest.MapFile{Data: []byte("a custom tag")}
	for _, name := range []string{"fetch.txt", "notes.txt"} {
		tag := files["tagmanifest-sha256.txt"]
		tag.Data = fmt.Appendf(tag.Data, "%x %s\n", sha256.Sum256(files[name].Data), name)
	}
	source := &observedFS{FS: files}
	bag, err := bagit.Open(source)
	assert.NilError(t, err)
	assert.NilError(t, bag.CheckCompleteness(t.Context()))
	assert.NilError(t, bag.CheckPayloadOxum(t.Context()))
	assert.Equal(t, source.reads["data/hello.txt"], 0)
	clear(source.reads)
	assert.NilError(t, bag.Verify(t.Context()))
	assert.Equal(t, len(source.reads), len(files))
	for name := range files {
		assert.Equal(t, source.reads[name], 1, name)
	}
	clear(source.reads)
	_, err = bag.SnapshotForUpdate(t.Context())
	assert.NilError(t, err)
	for name := range files {
		want := 1
		if name == "data/hello.txt" || name == "notes.txt" {
			want = 0
		}
		assert.Equal(t, source.reads[name], want, name)
	}
}

func TestVerifyCancellationStopsPayloadRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	started, resume := make(chan struct{}), make(chan struct{})
	source := &observedFS{FS: exampleBag(), read: func(name string) {
		if name == "data/hello.txt" {
			close(started)
			<-resume
		}
	}}
	bag, err := bagit.Open(source)
	assert.NilError(t, err)
	result := make(chan error, 1)
	go func() { result <- bag.Verify(ctx) }()
	select {
	case <-started:
		cancel()
		close(resume)
		assert.ErrorIs(t, <-result, context.Canceled)
	case err := <-result:
		t.Fatalf("verification returned before attempting payload read: %v", err)
	}
}

func TestParallelVerificationReportsSortedFailure(t *testing.T) {
	files := exampleBag()
	delete(files, "manifest-sha512.txt")
	delete(files, "tagmanifest-sha256.txt")
	delete(files, "bag-info.txt")
	delete(files, "data/hello.txt")
	manifest := files["manifest-sha256.txt"]
	manifest.Data = nil
	for _, name := range []string{"data/alpha", "data/bravo", "data/charlie"} {
		files[name] = &fstest.MapFile{Data: []byte("wrong")}
		manifest.Data = fmt.Appendf(manifest.Data, "%x %s\n", sha256.Sum256(nil), name)
	}
	first, second := make(chan struct{}), make(chan struct{})
	source := &observedFS{FS: files, read: func(name string) {
		switch name {
		case "data/alpha":
			close(first)
			<-second
		case "data/bravo":
			<-first
			close(second)
		}
	}}
	bag, err := bagit.OpenWithOptions(source, bagit.OpenOptions{VerificationWorkers: 2})
	assert.NilError(t, err)
	err = bag.Verify(t.Context())
	var checksum *bagit.ChecksumError
	assert.Assert(t, errors.As(err, &checksum))
	assert.Equal(t, checksum.Path, "data/alpha")
	assert.Equal(t, source.peak, 2)
	assert.Equal(t, source.active, 0)
	assert.Equal(t, source.reads["data/charlie"], 0)
}

func TestExtractCancellationDiscardsDestination(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	source := &observedFS{FS: exampleBag(), read: func(name string) {
		if name == "data/hello.txt" {
			cancel()
		}
	}}
	bag, err := bagit.Open(source)
	assert.NilError(t, err)
	destination := filepath.Join(t.TempDir(), "extracted")
	assert.ErrorIs(t, bag.Extract(ctx, destination), context.Canceled)
	_, err = os.Stat(destination)
	assert.ErrorIs(t, err, fs.ErrNotExist)
}
