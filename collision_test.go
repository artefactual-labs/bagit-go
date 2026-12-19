package bagit_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
)

func TestPathConflicts(t *testing.T) {
	const manifest = "manifest-sha256.txt"
	files := fstest.MapFS{
		"bagit.txt":  {Data: []byte(declaration)},
		"BAGIT.TXT":  {},
		"data/Empty": {Mode: fs.ModeDir},
		"data/empty": {Mode: fs.ModeDir},
		manifest:     {},
	}
	for _, name := range []string{"data/strasse", "data/Straße", "data/Café", "data/Cafe\u0301", "data/Café.txt"} {
		files[name] = &fstest.MapFile{}
		files[manifest].Data = fmt.Appendf(files[manifest].Data, "%x %s\n", sha256.Sum256(nil), name)
	}
	source := &observedFS{FS: files}
	bag, err := bagit.Open(source)
	assert.NilError(t, err)
	conflicts, err := bag.PathConflicts(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, conflicts, []bagit.PathConflict{
		{Paths: []string{"BAGIT.TXT", "bagit.txt"}},
		{Paths: []string{"data/Cafe\u0301", "data/Café"}},
		{Paths: []string{"data/Empty", "data/empty"}},
		{Paths: []string{"data/Straße", "data/strasse"}},
		{Manifest: manifest, Paths: []string{"data/Cafe\u0301", "data/Café"}},
		{Manifest: manifest, Paths: []string{"data/Straße", "data/strasse"}},
	})
	assert.Equal(t, source.reads["data/Café"], 0)
	assert.NilError(t, bag.Verify(t.Context()))
}

func TestPathConflictsInIncompleteBag(t *testing.T) {
	files := exampleBag()
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	conflicts, err := bag.PathConflicts(t.Context())
	assert.NilError(t, err)
	assert.Equal(t, len(conflicts), 0)
	// Absent files can conflict even if the destination currently has
	// no corresponding entries.
	files["tagmanifest-sha256.txt"].Data = fmt.Appendf(nil, "%x A%%25\n%x a%%25\n", sha256.Sum256(nil), sha256.Sum256(nil))
	conflicts, err = bag.PathConflicts(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, conflicts, []bagit.PathConflict{{Manifest: "tagmanifest-sha256.txt", Paths: []string{"A%", "a%"}}})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = bag.PathConflicts(ctx)
	assert.ErrorIs(t, err, context.Canceled)
	files["manifest-sha256.txt"].Data = []byte("malformed")
	conflicts, err = bag.PathConflicts(t.Context())
	assert.ErrorIs(t, err, bagit.ErrInvalidBag)
	assert.Assert(t, conflicts == nil)
}

func TestReservedNamesUseStoredSpelling(t *testing.T) {
	for _, name := range []string{"bagit.txt", "data", "manifest-sha256.txt", "bag-info.txt", "fetch.txt", "tagmanifest-sha256.txt"} {
		t.Run(name, func(t *testing.T) {
			files := exampleBag()
			delete(files, "manifest-sha512.txt")
			delete(files, "tagmanifest-sha256.txt")
			files["fetch.txt"] = &fstest.MapFile{Data: []byte("https://example.org/a - data/hello.txt\n")}
			if name == "tagmanifest-sha256.txt" {
				files[name] = &fstest.MapFile{Data: []byte("bad contents")}
			}
			dir := t.TempDir()
			if name == "data" {
				files["DATA/hello.txt"] = files["data/hello.txt"]
				delete(files, "data/hello.txt")
			} else {
				files[strings.ToUpper(name)] = files[name]
				delete(files, name)
			}
			assert.NilError(t, os.CopyFS(dir, files))
			bag, err := bagit.Open(os.DirFS(dir))
			if name == "bagit.txt" {
				assert.ErrorIs(t, err, bagit.ErrInvalidBag)
				return
			}
			assert.NilError(t, err)
			switch name {
			case "data", "manifest-sha256.txt":
				assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrInvalidBag)
				return
			case "bag-info.txt":
				fields, err := bag.Metadata(t.Context())
				assert.NilError(t, err)
				assert.Equal(t, len(fields), 0)
			case "fetch.txt":
				fetches, err := bag.FetchEntries(t.Context())
				assert.NilError(t, err)
				assert.Equal(t, len(fetches), 0)
			}
			assert.NilError(t, bag.Verify(t.Context()))
			tags, err := bag.TagFiles(t.Context())
			assert.NilError(t, err)
			assert.Assert(t, slices.Contains(tags, strings.ToUpper(name)))
		})
	}
}

func TestUpdateProtectsCustomTags(t *testing.T) {
	for _, tc := range []struct {
		name, version, custom string
		opts                  bagit.UpdateOptions
	}{
		{"new payload manifest", "1.0", "MANIFEST-SHA512.TXT", bagit.UpdateOptions{AddAlgorithms: []string{"sha512"}}},
		{"new tag manifest", "1.0", "TAGMANIFEST-SHA256.TXT", bagit.UpdateOptions{AddTagAlgorithms: []string{"sha256"}}},
		{"generated metadata", "1.0", "BAG-INFO.TXT", bagit.UpdateOptions{}},
		{"conversion target", "0.95", "BAG-INFO.TXT", bagit.UpdateOptions{Version: "1.0"}},
		{"conversion removal", "0.95", "PACKAGE-INFO.TXT", bagit.UpdateOptions{Version: "1.0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			const original = "original tag contents"
			source := fstest.MapFS{
				"bagit.txt":           {Data: []byte(strings.Replace(declaration, "1.0", tc.version, 1))},
				"manifest-sha256.txt": {Data: fmt.Appendf(nil, "%x data/a\n", sha256.Sum256(nil))},
				"data/a":              {},
				tc.custom:             {Data: []byte(original)},
			}
			assert.NilError(t, os.CopyFS(dir, source))
			working := os.DirFS(dir)
			bag, err := bagit.Open(working)
			assert.NilError(t, err)
			baseline, err := bag.SnapshotForUpdate(t.Context())
			assert.NilError(t, err)
			_, lookupErr := fs.Stat(working, strings.ToLower(tc.custom))
			err = baseline.Update(t.Context(), dir, bagit.Changes{}, tc.opts)
			if lookupErr == nil {
				assert.ErrorIs(t, err, fs.ErrExist)
				assert.ErrorIs(t, err, bagit.ErrAmbiguousPath)
				assert.ErrorContains(t, err, tc.custom)
				// No declaration, metadata, or manifest may have been changed.
				before, readErr := fs.ReadDir(source, ".")
				assert.NilError(t, readErr)
				after, readErr := fs.ReadDir(working, ".")
				assert.NilError(t, readErr)
				assert.Equal(t, len(before), len(after))
				for path, file := range source {
					got, err := fs.ReadFile(working, path)
					assert.NilError(t, err)
					assert.Equal(t, string(got), string(file.Data))
				}
			} else {
				assert.ErrorIs(t, lookupErr, fs.ErrNotExist)
				assert.NilError(t, err)
			}
			assert.NilError(t, bag.Verify(t.Context()))
			got, err := fs.ReadFile(working, tc.custom)
			assert.NilError(t, err)
			assert.Equal(t, string(got), original)
		})
	}
}

func TestUpdateRejectsLossyTagManifestPaths(t *testing.T) {
	for _, tc := range []struct{ version, name string }{
		{"1.0", " other"}, {"0.97", "*other"}, {"0.97", " other"},
	} {
		t.Run(tc.version+"/"+tc.name, func(t *testing.T) {
			if runtime.GOOS == "windows" && strings.HasPrefix(tc.name, "*") {
				t.Skip("Windows cannot store asterisks in filenames")
			}
			dir := filepath.Join(t.TempDir(), "bag")
			assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{}, dir, bagit.CreateOptions{Version: tc.version}))
			assert.NilError(t, os.WriteFile(filepath.Join(dir, "other"), []byte("existing"), 0o600))
			bag, err := bagit.Open(os.DirFS(dir))
			assert.NilError(t, err)
			baseline, err := bag.SnapshotForUpdate(t.Context())
			assert.NilError(t, err)
			assert.NilError(t, os.WriteFile(filepath.Join(dir, tc.name), []byte("new"), 0o600))
			err = baseline.Update(t.Context(), dir, bagit.Changes{Added: []string{tc.name}}, bagit.UpdateOptions{})
			assert.ErrorIs(t, err, bagit.ErrInvalidSourcePath)
			assert.NilError(t, bag.Verify(t.Context()))
		})
	}
}

func TestDestinationAliases(t *testing.T) {
	for _, tc := range []struct{ first, second string }{
		{"a", "A"}, {"a/file", "A/file"}, {"a", "A/file"}, {"a/file", "A"},
	} {
		t.Run(tc.first+" and "+tc.second, func(t *testing.T) {
			dir := t.TempDir()
			assert.NilError(t, os.WriteFile(filepath.Join(dir, "a"), nil, 0o600))
			_, lookupErr := os.Stat(filepath.Join(dir, "A"))
			source := fstest.MapFS{tc.first: {Data: []byte("lower")}, tc.second: {Data: []byte("upper")}}
			dest := filepath.Join(dir, "bag")
			err := bagit.Create(t.Context(), source, dest, bagit.CreateOptions{})
			if lookupErr == nil {
				assert.ErrorIs(t, err, fs.ErrExist)
				assert.ErrorIs(t, err, bagit.ErrAmbiguousPath)
				assert.ErrorContains(t, err, "A")
				assert.ErrorContains(t, err, "a")
				_, err = os.Stat(dest)
				assert.ErrorIs(t, err, fs.ErrNotExist)
			} else {
				assert.ErrorIs(t, lookupErr, fs.ErrNotExist)
				assert.NilError(t, err)
				for name, file := range source {
					got, err := fs.ReadFile(os.DirFS(dest), "data/"+name)
					assert.NilError(t, err)
					assert.DeepEqual(t, got, file.Data)
				}
			}
		})
	}
}

func TestCreateRejectsNormalizationAliases(t *testing.T) {
	for _, paths := range [][]string{{"é", "e\u0301"}, {"docs/å\u0301/a", "docs/a\u030a\u0301/b"}, {"å\u0301", "a\u030a\u0301/b"}} {
		t.Run(paths[0], func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "bag")
			source := fstest.MapFS{paths[0]: {}, paths[1]: {}}
			assert.ErrorIs(t, bagit.Create(t.Context(), source, dest, bagit.CreateOptions{}), bagit.ErrAmbiguousPath)
			assert.ErrorIs(t, bagit.Create(t.Context(), fstest.MapFS{}, dest, bagit.CreateOptions{TagFiles: source}), bagit.ErrAmbiguousPath)
			_, err := os.Lstat(dest)
			assert.ErrorIs(t, err, fs.ErrNotExist)
		})
	}
}

func TestCreateInPlaceRestoresNormalizationAliases(t *testing.T) {
	dir := t.TempDir()
	assert.NilError(t, os.WriteFile(filepath.Join(dir, "é"), []byte("original"), 0o600))
	if _, err := os.Stat(filepath.Join(dir, "e\u0301")); err == nil {
		t.Skip("filesystem normalizes names")
	} else {
		assert.ErrorIs(t, err, fs.ErrNotExist)
	}
	assert.NilError(t, os.WriteFile(filepath.Join(dir, "e\u0301"), []byte("other"), 0o600))
	assert.ErrorIs(t, bagit.CreateInPlace(t.Context(), dir, bagit.CreateOptions{}), bagit.ErrAmbiguousPath)
	for name, want := range map[string]string{"é": "original", "e\u0301": "other"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		assert.NilError(t, err)
		assert.Equal(t, string(data), want)
	}
}
