package bagit_test

import (
	"context"
	"crypto/fips140"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
)

func TestCreate(t *testing.T) {
	for _, version := range []string{"0.97", "1.0"} {
		t.Run(version, func(t *testing.T) {
			source := fstest.MapFS{
				"empty":   {Mode: fs.ModeDir},
				"中文%.txt": {Data: []byte("hello")},
			}
			destination := filepath.Join(t.TempDir(), "bag")
			options := bagit.CreateOptions{
				Version:    version,
				Algorithms: []string{"sha256", "sha512"},
				Metadata: []bagit.MetadataField{
					{Label: "External-Identifier", Value: "one"},
					{Label: "External-Identifier", Value: "two"},
					{Label: "Note", Value: "first\nsecond"},
				},
				TagFiles: fstest.MapFS{"notes.txt": {Data: []byte("notes")}},
			}
			if version == "1.0" {
				options.Metadata = append(options.Metadata, bagit.MetadataField{Label: "Note", Value: " first \n\nlast\n"})
			}
			assert.NilError(t, bagit.Create(t.Context(), source, destination, options))
			assert.ErrorIs(t, bagit.Create(t.Context(), source, destination, options), fs.ErrExist)
			bag, err := bagit.Open(os.DirFS(destination))
			assert.NilError(t, err)
			assert.NilError(t, bag.Verify(t.Context()))
			decl, err := bag.Declaration()
			assert.NilError(t, err)
			assert.Equal(t, decl.Version, version)
			metadata, err := bag.Metadata(t.Context())
			assert.NilError(t, err)
			assert.DeepEqual(t, metadata, append(options.Metadata, bagit.MetadataField{Label: "Payload-Oxum", Value: "5.1"}))
			assert.NilError(t, bag.CheckPayloadOxum(t.Context()))
			payload, err := bag.Payload()
			assert.NilError(t, err)
			contents, err := fs.ReadFile(payload, "中文%.txt")
			assert.NilError(t, err)
			assert.Equal(t, string(contents), "hello")
			empty, err := fs.ReadDir(payload, "empty")
			assert.NilError(t, err)
			assert.Equal(t, len(empty), 0)
			tags, err := bag.TagFiles(t.Context())
			assert.NilError(t, err)
			assert.DeepEqual(t, tags, []string{
				"bag-info.txt", "bagit.txt", "manifest-sha256.txt", "manifest-sha512.txt",
				"notes.txt", "tagmanifest-sha256.txt", "tagmanifest-sha512.txt",
			})
		})
	}
}

func TestCreationVerification(t *testing.T) {
	for _, method := range []string{"Create", "CreateInPlace"} {
		for _, tc := range []struct {
			name, path, replacement string
			verifyPayload           bool
			wantError               string
		}{
			{"default uses first pass", "data/file", "edit", false, ""},
			{"verify detects same-size edit", "data/file", "edit", true, "checksum mismatch"},
			{"default checks size", "data/file", "longer", false, "Payload-Oxum"},
			{"default verifies tags", "notes.txt", "edit", false, "checksum mismatch"},
			{"verify accepts unchanged payload", "data/file", "good", true, ""},
		} {
			t.Run(method+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				source := fstest.MapFS{"file": {Data: []byte("good")}}
				// Both creators copy optional tags after hashing the payload.
				// Reading the last tag lets us change a staged file at that
				// point without racing the writer or relying on a delay.
				tags := &observedFS{
					FS: fstest.MapFS{"notes.txt": {Data: []byte("note")}, "other.txt": {}},
					read: func(name string) {
						if name != "other.txt" {
							return
						}
						paths, err := fs.Glob(os.DirFS(dir), "*/"+tc.path)
						assert.NilError(t, err)
						assert.Equal(t, len(paths), 1)
						assert.NilError(t, os.WriteFile(filepath.Join(dir, paths[0]), []byte(tc.replacement), 0o600))
					},
				}
				opts := bagit.CreateOptions{TagFiles: tags, VerifyPayload: tc.verifyPayload}
				dest := filepath.Join(dir, "bag")
				var err error
				if method == "CreateInPlace" {
					dest = dir
					assert.NilError(t, os.CopyFS(dir, source))
					err = bagit.CreateInPlace(t.Context(), dir, opts)
				} else {
					err = bagit.Create(t.Context(), source, dest, opts)
				}
				if tc.wantError != "" {
					assert.ErrorIs(t, err, bagit.ErrInvalidBag)
					assert.ErrorContains(t, err, tc.wantError)
					if method == "CreateInPlace" {
						assertPaths(t, os.DirFS(dir), "file")
					} else {
						assertPaths(t, os.DirFS(dir))
					}
					return
				}
				assert.NilError(t, err)
				bag, err := bagit.Open(os.DirFS(dest))
				assert.NilError(t, err)
				assert.NilError(t, bag.CheckCompleteness(t.Context()))
				err = bag.Verify(t.Context())
				if tc.replacement == "good" {
					assert.NilError(t, err)
				} else {
					mismatch, ok := errors.AsType[*bagit.ChecksumError](err)
					assert.Assert(t, ok)
					assert.Equal(t, mismatch.Path, tc.path)
				}
			})
		}
	}
}

func TestCreateRejectsMismatchedManifest(t *testing.T) {
	const name = "café.txt"
	const manifest = "manifest-sha256.txt"
	dir := t.TempDir()
	data := []byte("good")
	packed := fmt.Sprintf("%x", sha256.Sum256(data))
	recorded := fmt.Sprintf("%x", sha256.Sum256([]byte("edit")))

	// Create checks for cancellation between writing and reading the
	// manifest. Edit it at that point without racing the writer.
	var once sync.Once
	ctx := observedContext{Context: t.Context(), check: func() {
		paths, err := fs.Glob(os.DirFS(dir), "*/"+manifest)
		assert.NilError(t, err)
		if len(paths) == 0 {
			return
		}
		once.Do(func() {
			path := filepath.Join(dir, paths[0])
			// A destination may store the name in a different Unicode form.
			payload := filepath.Join(filepath.Dir(path), "data")
			assert.NilError(t, os.Rename(filepath.Join(payload, name), filepath.Join(payload, "cafe\u0301.txt")))
			assert.NilError(t, os.WriteFile(path, []byte(recorded+"  data/"+name+"\n"), 0o600))
		})
	}}
	// Omit tag manifests so only the comparison with the packing digest
	// can catch the changed entry.
	opts := bagit.CreateOptions{Algorithms: []string{"sha256"}, TagAlgorithms: []string{}}
	err := bagit.Create(ctx, fstest.MapFS{name: {Data: data}}, filepath.Join(dir, "bag"), opts)
	assert.ErrorIs(t, err, bagit.ErrInvalidBag)
	mismatch, ok := errors.AsType[*bagit.ChecksumError](err)
	assert.Assert(t, ok)
	assert.DeepEqual(t, mismatch, &bagit.ChecksumError{
		Manifest: manifest, Algorithm: "sha256", Path: "data/" + name, Expected: recorded, Actual: packed,
	})
	assertPaths(t, os.DirFS(dir))
}

type observedContext struct {
	context.Context
	check func()
}

func (c observedContext) Err() error {
	c.check()
	return c.Context.Err()
}

func TestCreateLegacyPathWithTrailingSpace(t *testing.T) {
	// A non-breaking space also round-trips on Windows, where a trailing
	// ASCII space cannot be written.
	const name = "slide.tif\u00a0"
	dir := filepath.Join(t.TempDir(), "bag")
	assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{name: {}}, dir, bagit.CreateOptions{Version: "0.97"}))
	bag, err := bagit.Open(os.DirFS(dir))
	assert.NilError(t, err)
	manifests, err := bag.Manifests(t.Context())
	assert.NilError(t, err)
	assert.Equal(t, manifests[0].Entries[0].Path, "data/"+name)
	assert.NilError(t, bag.Verify(t.Context()))
}

func TestCreateKeepsWorkingDirectoryOutOfPayload(t *testing.T) {
	root := t.TempDir()
	assert.NilError(t, os.WriteFile(filepath.Join(root, "original.txt"), []byte("original"), 0o600))
	destination := filepath.Join(root, "bag")
	assert.NilError(t, bagit.Create(t.Context(), os.DirFS(root), destination, bagit.CreateOptions{}))
	entries, err := os.ReadDir(filepath.Join(destination, "data"))
	assert.NilError(t, err)
	assert.Equal(t, len(entries), 1)
	assert.Equal(t, entries[0].Name(), "original.txt")
}

func TestCreateCanOmitTagManifests(t *testing.T) {
	destination := filepath.Join(t.TempDir(), "bag")
	assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{}, destination, bagit.CreateOptions{TagAlgorithms: []string{}}))
	bag, err := bagit.Open(os.DirFS(destination))
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	tags, err := bag.TagFiles(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, tags, []string{"bag-info.txt", "bagit.txt", "manifest-sha512.txt"})
}

func TestPortableDirectoryRoundTrip(t *testing.T) {
	// Keep every component short while exceeding the traditional Win32 path limit.
	entry := "資料/" + strings.Repeat("nested directory/", 17) + "File 100%.bin"
	const tag = "metadata/来歴.txt"
	for _, mode := range []string{"copy", "in-place"} {
		t.Run(mode, func(t *testing.T) {
			source := t.TempDir()
			native := filepath.FromSlash(entry)
			input := filepath.Join(source, native)
			assert.NilError(t, os.MkdirAll(filepath.Dir(input), 0o700))
			assert.NilError(t, os.WriteFile(input, []byte("first\r\n\x00"), 0o600))

			directory := source
			options := bagit.CreateOptions{
				Algorithms:    []string{"sha256", "sha512"},
				TagAlgorithms: []string{"sha384"},
				TagFiles:      fstest.MapFS{tag: {Data: []byte("provenance\r\n")}},
			}
			if mode == "in-place" {
				assert.NilError(t, bagit.CreateInPlace(t.Context(), directory, options))
			} else {
				directory = filepath.Join(t.TempDir(), "New bag")
				assert.NilError(t, bagit.Create(t.Context(), os.DirFS(source), directory, options))
			}
			root, err := os.OpenRoot(directory)
			assert.NilError(t, err)
			t.Cleanup(func() { assert.NilError(t, root.Close()) })
			bag, err := bagit.OpenDirectory(root, bagit.DirectoryOptions{})
			assert.NilError(t, err)
			assert.NilError(t, bag.Verify(t.Context()))
			manifests, err := bag.Manifests(t.Context())
			assert.NilError(t, err)
			assert.Equal(t, manifests[0].Entries[0].Path, "data/"+entry)
			assert.Equal(t, len(manifests), 3)
			assert.Equal(t, manifests[2].Name, "tagmanifest-sha384.txt")

			baseline, err := bag.SnapshotForUpdate(t.Context())
			assert.NilError(t, err)
			replacement := []byte("changed\r\n\x00")
			assert.NilError(t, root.WriteFile(filepath.Join("data", native), replacement, 0o600))
			assert.NilError(t, baseline.Update(t.Context(), directory, bagit.Changes{
				Replaced: []string{"data/" + entry},
			}, bagit.UpdateOptions{}))
			assert.NilError(t, bag.Verify(t.Context()))

			destination := filepath.Join(t.TempDir(), "Copy")
			assert.NilError(t, bag.Extract(t.Context(), destination))
			copied, err := bagit.Open(os.DirFS(destination))
			assert.NilError(t, err)
			assert.NilError(t, copied.Verify(t.Context()))
			got, err := os.ReadFile(filepath.Join(destination, "data", native))
			assert.NilError(t, err)
			assert.DeepEqual(t, got, replacement)
			got, err = os.ReadFile(filepath.Join(destination, filepath.FromSlash(tag)))
			assert.NilError(t, err)
			assert.Equal(t, string(got), "provenance\r\n")
		})
	}
}

func TestCreateRemovesFailedWork(t *testing.T) {
	for _, mode := range []string{"reserved tag", "cancelled copy"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			destination := filepath.Join(root, "bag")
			var source fs.FS = exampleBag()
			var opts bagit.CreateOptions
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if mode == "reserved tag" {
				opts.TagFiles = fstest.MapFS{"bagit.txt": {Data: []byte(declaration)}}
			} else {
				source = &observedFS{FS: source, read: func(string) { cancel() }}
			}
			err := bagit.Create(ctx, source, destination, opts)
			if mode == "reserved tag" {
				assert.ErrorIs(t, err, bagit.ErrInvalidBag)
			} else {
				assert.ErrorIs(t, err, context.Canceled)
			}
			entries, err := os.ReadDir(root)
			assert.NilError(t, err)
			assert.Equal(t, len(entries), 0)
		})
	}
}

// Compare the whole remaining tree, including temporary directories. Directory
// timestamps observed by ReadDir and Stat need not agree on Windows.
func assertPaths(t *testing.T, source fs.FS, want ...string) {
	t.Helper()
	var got []string
	err := fs.WalkDir(source, ".", func(path string, _ fs.DirEntry, err error) error {
		if err == nil && path != "." {
			got = append(got, path)
		}
		return err
	})
	assert.NilError(t, err)
	assert.DeepEqual(t, got, want)
}

func TestCreationRejectsInvalidOptions(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "bag")
	files := fstest.MapFS{"original": {}}
	assert.NilError(t, os.CopyFS(dir, files))
	for _, tc := range []struct {
		name string
		opts bagit.CreateOptions
		want error
	}{
		{"version", bagit.CreateOptions{Version: "0.95"}, bagit.ErrUnsupportedVersion},
		{"unsupported hash", bagit.CreateOptions{Algorithms: []string{"unknown"}}, bagit.ErrUnsupportedAlgorithm},
		{"duplicate hash", bagit.CreateOptions{Algorithms: []string{"sha256", "md5", "sha256"}}, bagit.ErrInvalidBag},
		{"tag hash", bagit.CreateOptions{TagAlgorithms: []string{"SHA-256"}}, bagit.ErrUnsupportedAlgorithm},
		{"label injection", bagit.CreateOptions{Metadata: []bagit.MetadataField{{Label: "Note\nOther"}}}, bagit.ErrInvalidBag},
		{"label whitespace", bagit.CreateOptions{Metadata: []bagit.MetadataField{{Label: "Note\u00a0"}}}, bagit.ErrInvalidBag},
		{"continuation space", bagit.CreateOptions{Metadata: []bagit.MetadataField{{Label: "Note", Value: "one\n  indented"}}}, bagit.ErrInvalidBag},
		{"continuation tab", bagit.CreateOptions{Metadata: []bagit.MetadataField{{Label: "Note", Value: "one\r\n\tindented"}}}, bagit.ErrInvalidBag},
		{"legacy whitespace", bagit.CreateOptions{Version: "0.97", Metadata: []bagit.MetadataField{{Label: "Note", Value: "one \ntwo"}}}, bagit.ErrInvalidBag},
		{"legacy blank line", bagit.CreateOptions{Version: "0.97", Metadata: []bagit.MetadataField{{Label: "Note", Value: "one\n\ntwo"}}}, bagit.ErrInvalidBag},
		{"NUL", bagit.CreateOptions{Metadata: []bagit.MetadataField{{Label: "Note", Value: "a\x00b"}}}, bagit.ErrInvalidBag},
		{"invalid encoding", bagit.CreateOptions{Metadata: []bagit.MetadataField{{Label: "Note", Value: "\xff"}}}, bagit.ErrInvalidBag},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorIs(t, bagit.Create(t.Context(), files, dst, tc.opts), tc.want)
			assert.ErrorIs(t, bagit.CreateInPlace(t.Context(), dir, tc.opts), tc.want)
			assertPaths(t, os.DirFS(dir), "original")
		})
	}
}

func TestStrictFIPSChecksums(t *testing.T) {
	// Go reads the FIPS mode at process startup.
	if os.Getenv("GODEBUG") != "fips140=only" {
		binary, err := os.Executable()
		assert.NilError(t, err)
		// #nosec G204 -- Re-run this test in the current test binary.
		cmd := exec.CommandContext(t.Context(), binary, "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), "GODEBUG=fips140=only")
		output, err := cmd.CombinedOutput()
		assert.NilError(t, err, "%s", output)
		return
	}
	assert.Assert(t, fips140.Enforced())
	dir := t.TempDir()
	assert.NilError(t, os.WriteFile(filepath.Join(dir, "empty"), nil, 0o600))
	for _, opts := range []bagit.CreateOptions{
		{Algorithms: []string{"md5", "sha256"}},
		{TagAlgorithms: []string{"sha1"}},
	} {
		assert.ErrorIs(t, bagit.CreateInPlace(t.Context(), dir, opts), bagit.ErrUnsupportedAlgorithm)
		assertPaths(t, os.DirFS(dir), "empty")
	}
	assert.NilError(t, bagit.CreateInPlace(t.Context(), dir, bagit.CreateOptions{Algorithms: []string{"sha256"}}))
	bag, err := bagit.OpenWithOptions(os.DirFS(dir), bagit.OpenOptions{VerificationWorkers: 2})
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	manifest := []byte("d41d8cd98f00b204e9800998ecf8427e  data/empty\n")
	assert.NilError(t, os.WriteFile(filepath.Join(dir, "manifest-md5.txt"), manifest, 0o600))
	assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrUnsupportedAlgorithm)
}

func TestWriteDestinations(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing", "bag")
	files := exampleBag()
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	opts := bagit.CreateOptions{}
	assert.ErrorIs(t, bagit.Create(t.Context(), nil, missing, opts), fs.ErrInvalid)
	assert.ErrorIs(t, bagit.Create(t.Context(), files, "", opts), fs.ErrInvalid)
	assert.ErrorIs(t, bagit.Create(t.Context(), files, missing, opts), fs.ErrNotExist)
	assert.ErrorIs(t, bagit.CreateInPlace(t.Context(), "", opts), fs.ErrInvalid)
	assert.ErrorIs(t, bagit.CreateInPlace(t.Context(), missing, opts), fs.ErrNotExist)
	assert.ErrorIs(t, bag.Extract(t.Context(), ""), fs.ErrInvalid)
	assert.ErrorIs(t, bag.ExtractPayload(t.Context(), missing), fs.ErrNotExist)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	assert.ErrorIs(t, bag.Extract(ctx, missing), context.Canceled)
	assert.ErrorIs(t, bagit.Create(ctx, files, missing, opts), context.Canceled)
	assertPaths(t, os.DirFS(dir))
}

func TestCreateRejectsUnreadableAndSpecialFiles(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "bag")
	for _, tc := range []struct {
		name  string
		files fs.FS
		want  error
	}{
		{"broken link", fstest.MapFS{"link": {Mode: fs.ModeSymlink, Data: []byte("../outside")}}, bagit.ErrInvalidSourcePath},
		{"pipe", fstest.MapFS{"pipe": {Mode: fs.ModeNamedPipe}}, bagit.ErrInvalidSourcePath},
		{"NUL", fstest.MapFS{"bad\x00name": {}}, bagit.ErrInvalidSourcePath},
		{"unreadable", unreadableTagFS{MapFS: fstest.MapFS{"bad": {}}, name: "bad"}, fs.ErrNotExist},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorIs(t, bagit.Create(t.Context(), tc.files, dst, bagit.CreateOptions{}), tc.want)
			assert.ErrorIs(t, bagit.Create(t.Context(), fstest.MapFS{}, dst, bagit.CreateOptions{TagFiles: tc.files}), tc.want)
			assertPaths(t, os.DirFS(dir))
		})
	}
}

func TestCreateInPlaceProtectsRecoveryDirectory(t *testing.T) {
	dir := t.TempDir()
	const file = ".bagit-pack-previous/data/file"
	assert.NilError(t, os.CopyFS(dir, fstest.MapFS{file: {Data: []byte("recover me")}}))
	assert.ErrorIs(t, bagit.CreateInPlace(t.Context(), dir, bagit.CreateOptions{}), fs.ErrExist)
	assertPaths(t, os.DirFS(dir), ".bagit-pack-previous", ".bagit-pack-previous/data", file)
	data, err := fs.ReadFile(os.DirFS(dir), file)
	assert.NilError(t, err)
	assert.Equal(t, string(data), "recover me")
}

func TestCreateInPlaceRestoresLinksOnFailure(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a")
	assert.NilError(t, os.WriteFile(file, []byte("preserve"), 0o600))
	link := filepath.Join(dir, "z")
	if err := os.Symlink("a", link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	assert.ErrorIs(t, bagit.CreateInPlace(t.Context(), dir, bagit.CreateOptions{}), bagit.ErrInvalidSourcePath)
	target, err := os.Readlink(link)
	assert.NilError(t, err)
	assert.Equal(t, target, "a")
	data, err := os.ReadFile(link)
	assert.NilError(t, err)
	assert.Equal(t, string(data), "preserve")
}

func TestCreateOwnsPayloadOxum(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bag")
	opts := bagit.CreateOptions{Metadata: []bagit.MetadataField{
		{Label: "Payload-Oxum", Value: "123.4"},
		{Label: "Note", Value: "preserve"},
		{Label: "payload-oxum", Value: "bogus"},
	}}
	assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{"object": {Data: []byte("abc")}}, dir, opts))
	bag, err := bagit.Open(os.DirFS(dir))
	assert.NilError(t, err)
	fields, err := bag.Metadata(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, fields, []bagit.MetadataField{
		{Label: "Payload-Oxum", Value: "3.1"},
		{Label: "Note", Value: "preserve"},
	})
}

func TestCreateInPlaceRollsBackBeforeRetry(t *testing.T) {
	directory := t.TempDir()
	assert.NilError(t, os.Mkdir(filepath.Join(directory, "data"), 0o700))
	assert.NilError(t, os.Mkdir(filepath.Join(directory, "empty"), 0o700))
	original := filepath.Join(directory, "data", "original.txt")
	assert.NilError(t, os.WriteFile(original, []byte("original"), 0o600))
	options := bagit.CreateOptions{TagFiles: fstest.MapFS{"bagit.txt": {}}}
	assert.ErrorIs(t, bagit.CreateInPlace(t.Context(), directory, options), bagit.ErrInvalidBag)
	contents, err := os.ReadFile(original)
	assert.NilError(t, err)
	assert.Equal(t, string(contents), "original")
	entries, err := os.ReadDir(directory)
	assert.NilError(t, err)
	assert.Equal(t, len(entries), 2)

	assert.NilError(t, bagit.CreateInPlace(t.Context(), directory, bagit.CreateOptions{}))
	bag, err := bagit.Open(os.DirFS(directory))
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	payload, err := bag.Payload()
	assert.NilError(t, err)
	contents, err = fs.ReadFile(payload, "data/original.txt")
	assert.NilError(t, err)
	assert.Equal(t, string(contents), "original")
	empty, err := fs.ReadDir(payload, "empty")
	assert.NilError(t, err)
	assert.Equal(t, len(empty), 0)
	assert.ErrorIs(t, bagit.CreateInPlace(t.Context(), directory, bagit.CreateOptions{}), fs.ErrExist)
	assert.NilError(t, bag.Verify(t.Context()))
}

func TestCreateInPlaceCancelsWithoutMovingPayload(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "original.txt")
	assert.NilError(t, os.WriteFile(path, []byte("original"), 0o600))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	assert.ErrorIs(t, bagit.CreateInPlace(ctx, directory, bagit.CreateOptions{}), context.Canceled)
	contents, err := os.ReadFile(path)
	assert.NilError(t, err)
	assert.Equal(t, string(contents), "original")
}
