package bagit_test

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
)

func TestUpdateRejectsInvalidInputsBeforeWriting(t *testing.T) {
	baseline, original, working := prepareUpdate(t, "1.0")
	var empty bagit.UpdateBaseline
	assert.ErrorIs(t, empty.Update(t.Context(), working, bagit.Changes{Added: []string{"new"}}, bagit.UpdateOptions{}), fs.ErrInvalid)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	assert.ErrorIs(t, baseline.Update(cancelled, working, bagit.Changes{}, bagit.UpdateOptions{}), context.Canceled)
	assert.ErrorIs(t, baseline.Update(t.Context(), filepath.Join(working, "absent"), bagit.Changes{}, bagit.UpdateOptions{}), fs.ErrNotExist)
	for _, tc := range []struct {
		name    string
		changes bagit.Changes
		opts    bagit.UpdateOptions
		want    error
	}{
		{"unsupported version", bagit.Changes{}, bagit.UpdateOptions{Version: "0.91"}, bagit.ErrUnsupportedVersion},
		{"payload algorithm", bagit.Changes{}, bagit.UpdateOptions{AddAlgorithms: []string{"crc32"}}, bagit.ErrUnsupportedAlgorithm},
		{"tag algorithm", bagit.Changes{}, bagit.UpdateOptions{AddTagAlgorithms: []string{"bad"}}, bagit.ErrUnsupportedAlgorithm},
		{"metadata", bagit.Changes{}, bagit.UpdateOptions{Metadata: []bagit.MetadataField{{Label: "bad:name"}}}, bagit.ErrInvalidBag},
		{"indented continuation", bagit.Changes{}, bagit.UpdateOptions{Metadata: []bagit.MetadataField{{Label: "Note", Value: "one\n two"}}}, bagit.ErrInvalidBag},
		{"legacy blank line", bagit.Changes{}, bagit.UpdateOptions{Version: "0.97", Metadata: []bagit.MetadataField{{Label: "Note", Value: "one\n\ntwo"}}}, bagit.ErrInvalidBag},
		{"traversal", bagit.Changes{Added: []string{"data/../file"}}, bagit.UpdateOptions{}, bagit.ErrInvalidSourcePath},
		{"generated", bagit.Changes{Removed: []string{"bag-info.txt"}}, bagit.UpdateOptions{}, bagit.ErrInvalidSourcePath},
		{"conflict", bagit.Changes{Replaced: []string{"unlisted.txt"}, Removed: []string{"unlisted.txt"}}, bagit.UpdateOptions{}, bagit.ErrInvalidBag},
		{"already exists", bagit.Changes{Added: []string{"data/object.tif"}}, bagit.UpdateOptions{}, bagit.ErrInvalidBag},
		{"never added", bagit.Changes{Added: []string{"data/new"}}, bagit.UpdateOptions{}, bagit.ErrInvalidBag},
		{"never removed", bagit.Changes{Removed: []string{"data/object.tif"}}, bagit.UpdateOptions{}, bagit.ErrInvalidBag},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.ErrorIs(t, baseline.Update(t.Context(), working, tc.changes, tc.opts), tc.want)
		})
	}
	for _, name := range []string{"manifest-sha512.txt", "tagmanifest-sha512.txt", "extra"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(working, name)
			assert.NilError(t, os.WriteFile(path, []byte("unexpected"), 0o600))
			err := baseline.Update(t.Context(), working, bagit.Changes{}, bagit.UpdateOptions{})
			assert.ErrorIs(t, err, bagit.ErrInvalidBag)
			assert.ErrorContains(t, err, name)
			assert.NilError(t, os.Remove(path))
		})
	}
	for _, name := range []string{"bagit.txt", "bag-info.txt", "manifest-sha256.txt", "manifest-sha384.txt", "tagmanifest-sha256.txt"} {
		got, err := fs.ReadFile(os.DirFS(working), name)
		assert.NilError(t, err)
		want, err := fs.ReadFile(os.DirFS(original), name)
		assert.NilError(t, err)
		assert.DeepEqual(t, got, want)
	}
}

func TestLegacyMetadataConversion(t *testing.T) {
	for _, collision := range []bool{false, true} {
		t.Run(fmt.Sprint(collision), func(t *testing.T) {
			files := fstest.MapFS{
				"bagit.txt":           {Data: []byte(strings.Replace(declaration, "1.0", "0.95", 1))},
				"package-info.txt":    {Data: []byte("Note: original\n")},
				"data":                {Mode: fs.ModeDir},
				"manifest-sha256.txt": {},
			}
			if collision {
				files["bag-info.txt"] = &fstest.MapFile{Data: []byte("custom tag")}
			}
			dir := t.TempDir()
			assert.NilError(t, os.CopyFS(dir, files))
			bag, err := bagit.Open(os.DirFS(dir))
			assert.NilError(t, err)
			baseline, err := bag.SnapshotForUpdate(t.Context())
			assert.NilError(t, err)
			opts := bagit.UpdateOptions{AddTagAlgorithms: []string{"sha256"}}
			assert.ErrorIs(t, baseline.Update(t.Context(), dir, bagit.Changes{}, opts), bagit.ErrUnsupportedVersion)
			assert.NilError(t, baseline.Update(t.Context(), dir, bagit.Changes{}, bagit.UpdateOptions{}))
			opts.Version = "1.0"
			err = baseline.Update(t.Context(), dir, bagit.Changes{}, opts)
			if collision {
				assert.ErrorIs(t, err, fs.ErrExist)
				data, err := fs.ReadFile(os.DirFS(dir), "bag-info.txt")
				assert.NilError(t, err)
				assert.Equal(t, string(data), "custom tag")
				return
			}
			assert.NilError(t, err)
			assert.NilError(t, baseline.Update(t.Context(), dir, bagit.Changes{}, opts))
			assert.NilError(t, bag.Verify(t.Context()))
			_, err = os.Stat(filepath.Join(dir, "package-info.txt"))
			assert.ErrorIs(t, err, fs.ErrNotExist)
			fields, err := bag.Metadata(t.Context())
			assert.NilError(t, err)
			assert.DeepEqual(t, fields, []bagit.MetadataField{{Label: "Note", Value: "original"}, {Label: "Payload-Oxum", Value: "0.0"}})
		})
	}
}

func TestUpdateProtectsNewMetadata(t *testing.T) {
	for _, version := range []string{"0.95", "1.0"} {
		t.Run(version, func(t *testing.T) {
			files := fstest.MapFS{
				"bagit.txt":           {Data: []byte(strings.Replace(declaration, "1.0", version, 1))},
				"data":                {Mode: fs.ModeDir},
				"manifest-sha256.txt": {},
			}
			if version == "0.95" {
				files["package-info.txt"] = &fstest.MapFile{Data: []byte("Note: original\n")}
			}
			bag, err := bagit.Open(files)
			assert.NilError(t, err)
			snapshot, err := bag.SnapshotForUpdate(t.Context())
			assert.NilError(t, err)
			dir := t.TempDir()
			assert.NilError(t, os.CopyFS(dir, files))
			path := filepath.Join(dir, "bag-info.txt")
			assert.NilError(t, os.WriteFile(path, []byte("custom tag"), 0o600))
			opts := bagit.UpdateOptions{Version: "1.0", AddTagAlgorithms: []string{"sha256"}}
			assert.ErrorIs(t, snapshot.Update(t.Context(), dir, bagit.Changes{}, opts), fs.ErrExist)
			content, err := os.ReadFile(path)
			assert.NilError(t, err)
			assert.Equal(t, string(content), "custom tag")

			// Block an original manifest so installation stops after writing
			// the new metadata. A retry should accept the installed bytes.
			assert.NilError(t, os.Remove(path))
			blocked := filepath.Join(dir, "manifest-sha256.txt")
			assert.NilError(t, os.Remove(blocked))
			assert.NilError(t, os.Mkdir(blocked, 0o700))
			assert.ErrorContains(t, snapshot.Update(t.Context(), dir, bagit.Changes{}, opts), "manifest-sha256.txt")
			_, err = os.Stat(path)
			assert.NilError(t, err)
			assert.NilError(t, os.Remove(blocked))
			for range 2 {
				assert.NilError(t, snapshot.Update(t.Context(), dir, bagit.Changes{}, opts))
			}
			updated, err := bagit.Open(os.DirFS(dir))
			assert.NilError(t, err)
			assert.NilError(t, updated.Verify(t.Context()))
		})
	}
}

func TestUpdateProtectsNewManifests(t *testing.T) {
	t.Run("empty payload", func(t *testing.T) {
		files := fstest.MapFS{
			"bagit.txt":           {Data: []byte(declaration)},
			"data":                {Mode: fs.ModeDir},
			"manifest-sha256.txt": {},
		}
		bag, err := bagit.Open(files)
		assert.NilError(t, err)
		baseline, err := bag.SnapshotForUpdate(t.Context())
		assert.NilError(t, err)
		dir := t.TempDir()
		assert.NilError(t, os.CopyFS(dir, files))
		path := filepath.Join(dir, "manifest-sha512.txt")
		opts := bagit.UpdateOptions{AddAlgorithms: []string{"sha512"}}
		// An oversized read and an empty file must not compare equal.
		assert.NilError(t, os.WriteFile(path, []byte("unrelated"), 0o600))
		assert.ErrorIs(t, baseline.Update(t.Context(), dir, bagit.Changes{}, opts), fs.ErrExist)
		got, err := os.ReadFile(path)
		assert.NilError(t, err)
		assert.Equal(t, string(got), "unrelated")
		assert.NilError(t, os.WriteFile(path, nil, 0o600))
		assert.NilError(t, baseline.Update(t.Context(), dir, bagit.Changes{}, opts))
	})
	for _, name := range []string{"manifest-sha512.txt", "tagmanifest-sha512.txt"} {
		t.Run(name, func(t *testing.T) {
			baseline, _, working := prepareUpdate(t, "1.0")
			path := filepath.Join(working, name)
			opts := bagit.UpdateOptions{
				AddAlgorithms:    []string{"sha512"},
				AddTagAlgorithms: []string{"sha512"},
				Metadata:         []bagit.MetadataField{{Label: "Note", Value: "after"}},
			}
			before, err := fs.ReadFile(os.DirFS(working), "bag-info.txt")
			assert.NilError(t, err)
			assert.NilError(t, os.WriteFile(path, []byte("unrelated"), 0o600))
			err = baseline.Update(t.Context(), working, bagit.Changes{}, opts)
			assert.ErrorIs(t, err, fs.ErrExist)
			assert.ErrorContains(t, err, name)
			got, err := os.ReadFile(path)
			assert.NilError(t, err)
			assert.Equal(t, string(got), "unrelated")
			after, err := fs.ReadFile(os.DirFS(working), "bag-info.txt")
			assert.NilError(t, err)
			assert.DeepEqual(t, after, before)

			assert.NilError(t, os.Remove(path))
			for range 2 {
				assert.NilError(t, baseline.Update(t.Context(), working, bagit.Changes{}, opts))
			}
			bag, err := bagit.Open(os.DirFS(working))
			assert.NilError(t, err)
			assert.NilError(t, bag.Verify(t.Context()))
		})
	}
}

func TestConcurrentUpdatesFromOneBaseline(t *testing.T) {
	baseline, original, _ := prepareUpdate(t, "0.97")
	var wg sync.WaitGroup
	for i := range 4 {
		dir := t.TempDir()
		assert.NilError(t, os.CopyFS(dir, os.DirFS(original)))
		wg.Go(func() {
			opts := bagit.UpdateOptions{Metadata: []bagit.MetadataField{{Label: "Note", Value: fmt.Sprint(i)}}}
			if i%2 == 0 {
				opts.Version = "1.0"
				opts.AddAlgorithms = []string{"sha512"}
			}
			if err := baseline.Update(t.Context(), dir, bagit.Changes{}, opts); err != nil {
				t.Error(err)
				return
			}
			bag, err := bagit.Open(os.DirFS(dir))
			if err != nil {
				t.Error(err)
				return
			}
			if err := bag.Verify(t.Context()); err != nil {
				t.Error(err)
			}
			fields, err := bag.Metadata(t.Context())
			if err != nil || len(fields) == 0 || fields[len(fields)-1].Value != fmt.Sprint(i) {
				t.Errorf("update %d returned %v, %v", i, fields, err)
			}
		})
	}
	wg.Wait()
}

func prepareUpdate(t *testing.T, version string) (*bagit.UpdateBaseline, string, string) {
	t.Helper()
	parent := t.TempDir()
	original := filepath.Join(parent, "original")
	working := filepath.Join(parent, "working")
	assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{
		"metadata.xml": {Data: []byte("original metadata")},
		"object.tif":   {Data: []byte("original master")},
		"old.tif":      {Data: []byte("old derivative")},
	}, original, bagit.CreateOptions{
		Version: version, Algorithms: []string{"sha256", "sha384"},
		Metadata: []bagit.MetadataField{{Label: "Source-Organization", Value: "repository"}, {Label: "Contact-Name", Value: "before"}},
		TagFiles: fstest.MapFS{"metadata/custom.txt": {Data: []byte("custom tag")}},
	}))
	assert.NilError(t, os.Remove(filepath.Join(original, "tagmanifest-sha384.txt")))
	assert.NilError(t, os.WriteFile(filepath.Join(original, "unlisted.txt"), []byte("unlisted"), 0o600))
	bag, err := bagit.Open(os.DirFS(original))
	assert.NilError(t, err)
	baseline, err := bag.SnapshotForUpdate(t.Context())
	assert.NilError(t, err)
	assert.NilError(t, bag.Extract(t.Context(), working))
	return baseline, original, working
}

func TestSnapshotForUpdateChecksUnlistedTags(t *testing.T) {
	files := exampleBag()
	files["metadata/link.txt"] = &fstest.MapFile{Mode: fs.ModeSymlink}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	assert.NilError(t, bag.CheckCompleteness(t.Context()))

	_, err = bag.SnapshotForUpdate(t.Context())
	assert.ErrorIs(t, err, bagit.ErrInvalidSourcePath)
	assert.ErrorContains(t, err, "metadata/link.txt")
}

func TestSnapshotForUpdateWithoutOxum(t *testing.T) {
	files := exampleBag()
	delete(files, "bag-info.txt")
	delete(files, "tagmanifest-sha256.txt")
	var listings int
	source := observedReadDirFS{FS: files, readDir: func(name string) ([]fs.DirEntry, error) {
		if name == "data" {
			listings++
		}
		return fs.ReadDir(files, name)
	}}
	bag, err := bagit.Open(source)
	assert.NilError(t, err)
	baseline, err := bag.SnapshotForUpdate(t.Context())
	assert.NilError(t, err)
	assert.Equal(t, listings, 1)

	dir := t.TempDir()
	assert.NilError(t, os.CopyFS(dir, files))
	assert.NilError(t, baseline.Update(t.Context(), dir, bagit.Changes{}, bagit.UpdateOptions{}))
	updated, err := bagit.Open(os.DirFS(dir))
	assert.NilError(t, err)
	assert.NilError(t, updated.CheckPayloadOxum(t.Context()))
	assert.NilError(t, updated.Verify(t.Context()))
}

func TestSnapshotRejectsChangedGeneratedFiles(t *testing.T) {
	files := exampleBag()
	files["bag-info.txt"].Data = []byte("Contact-Name: changed\nPayload-Oxum: 5.1\n")
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	assert.NilError(t, bag.CheckCompleteness(t.Context()))
	snapshot, err := bag.SnapshotForUpdate(t.Context())
	assert.Assert(t, snapshot == nil)
	mismatch, ok := errors.AsType[*bagit.ChecksumError](err)
	assert.Assert(t, ok)
	assert.Equal(t, mismatch.Path, "bag-info.txt")
	assert.Equal(t, mismatch.Algorithm, "sha256")
}

func TestUpdateRejectsUndeclaredFetchReplacement(t *testing.T) {
	for _, listed := range []bool{false, true} {
		t.Run(fmt.Sprint(listed), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "bag")
			opts := bagit.CreateOptions{
				Version:  "0.97",
				TagFiles: fstest.MapFS{"fetch.txt": {Data: []byte("https://example.org/a - data/a\n")}},
			}
			if !listed {
				opts.TagAlgorithms = []string{}
			}
			assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{"a": {}}, dir, opts))
			bag, err := bagit.Open(os.DirFS(dir))
			assert.NilError(t, err)
			snapshot, err := bag.SnapshotForUpdate(t.Context())
			assert.NilError(t, err)
			replacement := []byte("https://example.org/other - data/a\n")
			assert.NilError(t, os.WriteFile(filepath.Join(dir, "fetch.txt"), replacement, 0o600))
			convert := bagit.UpdateOptions{Version: "1.0"}
			err = snapshot.Update(t.Context(), dir, bagit.Changes{}, convert)
			assert.ErrorIs(t, err, bagit.ErrInvalidBag)
			_, mismatch := errors.AsType[*bagit.ChecksumError](err)
			assert.Equal(t, mismatch, listed)
			decl, err := bag.Declaration()
			assert.NilError(t, err)
			assert.Equal(t, decl.Version, "0.97")
			assert.NilError(t, snapshot.Update(t.Context(), dir, bagit.Changes{Replaced: []string{"fetch.txt"}}, convert))
			assert.NilError(t, bag.Verify(t.Context()))
			raw, err := fs.ReadFile(os.DirFS(dir), "fetch.txt")
			assert.NilError(t, err)
			assert.DeepEqual(t, raw, replacement)
		})
	}
}

func TestUpdateLegacyTagManifests(t *testing.T) {
	for _, tc := range []struct{ version, metadata string }{
		{"0.95", "package-info.txt"}, {"0.96", "bag-info.txt"}, {"0.97", "bag-info.txt"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			const tag = "tagmanifest-sha256.txt"
			before := []byte("Note: before\n")
			files := fstest.MapFS{
				"bagit.txt":           {Data: []byte(strings.Replace(declaration, "1.0", tc.version, 1))},
				"data":                {Mode: fs.ModeDir},
				"manifest-sha256.txt": {},
				tc.metadata:           {Data: before},
				tag:                   {Data: fmt.Appendf(nil, "%x %s\n", sha256.Sum256(before), tc.metadata)},
			}
			dir := t.TempDir()
			assert.NilError(t, os.CopyFS(dir, files))
			bag, err := bagit.Open(os.DirFS(dir))
			assert.NilError(t, err)
			snapshot, err := bag.SnapshotForUpdate(t.Context())
			assert.NilError(t, err)
			opts := bagit.UpdateOptions{Metadata: []bagit.MetadataField{{Label: "Note", Value: "after"}}}
			assert.NilError(t, snapshot.Update(t.Context(), dir, bagit.Changes{}, opts))
			assert.NilError(t, bag.Verify(t.Context()))
			manifests, err := bag.Manifests(t.Context())
			assert.NilError(t, err)
			assert.Equal(t, len(manifests), 2)
			assert.Equal(t, manifests[1].Name, tag)
			content, err := fs.ReadFile(os.DirFS(dir), tc.metadata)
			assert.NilError(t, err)
			assert.Assert(t, strings.Contains(string(content), "Note: after"))
			assert.Assert(t, slices.Contains(manifests[1].Entries, bagit.ManifestEntry{
				Path: tc.metadata, Digest: fmt.Sprintf("%x", sha256.Sum256(content)),
			}))
		})
	}
}

func TestSnapshotForUpdateRejectsLegacyTagManifestDirectory(t *testing.T) {
	const name = "tagmanifest-sha256.txt"
	files := exampleBag()
	files["bagit.txt"].Data = []byte(strings.Replace(declaration, "1.0", "0.96", 1))
	delete(files, "bag-info.txt")
	files[name] = &fstest.MapFile{Mode: fs.ModeDir}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	assert.ErrorIs(t, bag.CheckCompleteness(t.Context()), bagit.ErrInvalidBag)

	_, err = bag.SnapshotForUpdate(t.Context())
	assert.ErrorIs(t, err, bagit.ErrInvalidBag)
	assert.ErrorContains(t, err, name+": expected a regular file")
}

func TestUpdateAddsTagManifestIndependently(t *testing.T) {
	baseline, original, working := prepareUpdate(t, "0.97")
	opts := bagit.UpdateOptions{AddTagAlgorithms: []string{"sha224"}}
	for range 2 {
		assert.NilError(t, baseline.Update(t.Context(), working, bagit.Changes{}, opts))
	}
	bag, err := bagit.Open(os.DirFS(working))
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	manifests, err := bag.Manifests(t.Context())
	assert.NilError(t, err)
	var names []string
	for _, manifest := range manifests {
		names = append(names, manifest.Name)
	}
	assert.DeepEqual(t, names, []string{"manifest-sha256.txt", "manifest-sha384.txt", "tagmanifest-sha224.txt", "tagmanifest-sha256.txt"})
	for _, name := range names[:2] {
		before, err := os.ReadFile(filepath.Join(original, name))
		assert.NilError(t, err)
		after, err := os.ReadFile(filepath.Join(working, name))
		assert.NilError(t, err)
		assert.DeepEqual(t, before, after)
	}
}

func TestUpdatePayloadAndMetadata(t *testing.T) {
	baseline, original, working := prepareUpdate(t, "0.97")
	assert.NilError(t, os.WriteFile(filepath.Join(working, "data", "metadata.xml"), []byte("updated metadata"), 0o600))
	assert.NilError(t, baseline.Update(t.Context(), working, bagit.Changes{Replaced: []string{"data/metadata.xml"}}, bagit.UpdateOptions{
		Metadata: []bagit.MetadataField{{Label: "Contact-Name", Value: "after"}, {Label: "Contact-Name", Value: "another"}},
	}))

	bag, err := bagit.Open(os.DirFS(working))
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	assert.NilError(t, bag.CheckPayloadOxum(t.Context()))
	fields, err := bag.Metadata(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, fields[:3], []bagit.MetadataField{
		{Label: "Source-Organization", Value: "repository"},
		{Label: "Contact-Name", Value: "after"},
		{Label: "Contact-Name", Value: "another"},
	})
	for _, name := range []string{"metadata/custom.txt", "unlisted.txt"} {
		before, err := fs.ReadFile(os.DirFS(original), name)
		assert.NilError(t, err)
		after, err := fs.ReadFile(os.DirFS(working), name)
		assert.NilError(t, err)
		assert.DeepEqual(t, before, after)
	}
	d, err := bag.Declaration()
	assert.NilError(t, err)
	assert.Equal(t, d.Version, "0.97")
	if python := os.Getenv("BAGIT_PYTHON"); python != "" {
		runBagitPython(t, python, `import bagit, sys; bagit.Bag(sys.argv[1]).validate()`, working)
	}

	assert.NilError(t, os.Remove(filepath.Join(working, "data", "old.tif")))
	assert.NilError(t, os.WriteFile(filepath.Join(working, "data", "new.tif"), []byte("new derivative"), 0o600))
	assert.NilError(t, baseline.Update(t.Context(), working, bagit.Changes{
		Replaced: []string{"data/metadata.xml"}, Removed: []string{"data/old.tif"}, Added: []string{"data/new.tif"},
	}, bagit.UpdateOptions{Version: "1.0"}))
	assert.NilError(t, bag.Verify(t.Context()))
	d, err = bag.Declaration()
	assert.NilError(t, err)
	assert.Equal(t, d.Version, "1.0")
	archive, err := bagit.Open(os.DirFS(original))
	assert.NilError(t, err)
	assert.NilError(t, archive.Verify(t.Context()))
	if python := os.Getenv("BAGIT_PYTHON"); python != "" {
		runBagitPython(t, python, `import bagit, sys; bagit.Bag(sys.argv[1]).validate()`, working)
	}
}

func TestUpdatePathEscaping(t *testing.T) {
	const entry = "data/100%.txt"
	const original = "original content"
	const replacement = "updated content"
	readerOptions := bagit.OpenOptions{PathEscaping: bagit.PathEscapingLineBreaksOnly}
	for _, tc := range []struct {
		name        string
		version     string
		newVersion  string
		encodedPath string
		output      bagit.OpenOptions
	}{
		{
			name: "omitted version retains escaping", version: "1.0",
			encodedPath: entry, output: readerOptions,
		},
		{
			name: "same version retains escaping", version: "1.0", newVersion: "1.0",
			encodedPath: entry, output: readerOptions,
		},
		{
			name: "conversion selects target rules", version: "0.97", newVersion: "1.0",
			encodedPath: "data/100%25.txt",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := fstest.MapFS{
				"bagit.txt":           {Data: []byte(strings.Replace(declaration, "1.0", tc.version, 1))},
				entry:                 {Data: []byte(original)},
				"manifest-sha256.txt": {Data: fmt.Appendf(nil, "%x %s\n", sha256.Sum256([]byte(original)), entry)},
			}
			if tc.version == "0.97" {
				// Conversion must also expand the split manifests to cover both files.
				files["data/untouched.txt"] = &fstest.MapFile{Data: []byte(original)}
				files["manifest-sha512.txt"] = &fstest.MapFile{Data: fmt.Appendf(nil, "%x data/untouched.txt\n", sha512.Sum512([]byte(original)))}
			}
			bag, err := bagit.OpenWithOptions(files, readerOptions)
			assert.NilError(t, err)
			baseline, err := bag.SnapshotForUpdate(t.Context())
			assert.NilError(t, err)

			working := filepath.Join(t.TempDir(), "working")
			assert.NilError(t, bag.Extract(t.Context(), working))
			assert.NilError(t, os.WriteFile(filepath.Join(working, filepath.FromSlash(entry)), []byte(replacement), 0o600))
			assert.NilError(t, baseline.Update(t.Context(), working, bagit.Changes{
				Replaced: []string{entry},
			}, bagit.UpdateOptions{Version: tc.newVersion}))

			updated, err := bagit.OpenWithOptions(os.DirFS(working), tc.output)
			assert.NilError(t, err)
			assert.NilError(t, updated.Verify(t.Context()))
			manifest, err := os.ReadFile(filepath.Join(working, "manifest-sha256.txt"))
			assert.NilError(t, err)
			assert.Assert(t, strings.Contains(string(manifest), "  "+tc.encodedPath+"\n"))
		})
	}
}

func TestUpdateConvertsFetchPathsAndCanRetry(t *testing.T) {
	const file = "data/50%.txt"
	const uri = "https://example.org/50%25.txt"
	for _, tc := range []struct {
		from, to      string
		before, after string
	}{
		{from: "1.0", to: "0.97", before: "data/50%25.txt", after: file},
		{from: "0.97", to: "1.0", before: file, after: "data/50%25.txt"},
	} {
		t.Run(tc.from+" to "+tc.to, func(t *testing.T) {
			parent := t.TempDir()
			original := filepath.Join(parent, "original")
			working := filepath.Join(parent, "working")
			assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{"50%.txt": {Data: []byte("hello")}}, original, bagit.CreateOptions{
				Version:    tc.from,
				Algorithms: []string{"sha256"},
				TagFiles:   fstest.MapFS{"fetch.txt": {Data: fmt.Appendf(nil, "%s 5 %s\n", uri, tc.before)}},
			}))
			bag, err := bagit.Open(os.DirFS(original))
			assert.NilError(t, err)
			baseline, err := bag.SnapshotForUpdate(t.Context())
			assert.NilError(t, err)
			assert.NilError(t, bag.Extract(t.Context(), working))

			badTarget := filepath.Join(working, "tagmanifest-sha256.txt")
			assert.NilError(t, os.Remove(badTarget))
			assert.NilError(t, os.Mkdir(badTarget, 0o700))
			options := bagit.UpdateOptions{Version: tc.to}
			err = baseline.Update(t.Context(), working, bagit.Changes{}, options)
			assert.ErrorContains(t, err, "tagmanifest-sha256.txt")
			converted, err := os.ReadFile(filepath.Join(working, "fetch.txt"))
			assert.NilError(t, err)
			assert.Equal(t, string(converted), fmt.Sprintf("%s 5 %s\n", uri, tc.after))

			assert.NilError(t, os.Remove(badTarget))
			assert.NilError(t, baseline.Update(t.Context(), working, bagit.Changes{}, options))
			updated, err := bagit.Open(os.DirFS(working))
			assert.NilError(t, err)
			assert.NilError(t, updated.Verify(t.Context()))
			entries, err := updated.FetchEntries(t.Context())
			assert.NilError(t, err)
			assert.DeepEqual(t, entries, []bagit.FetchEntry{{URI: uri, Size: "5", Path: file}})
		})
	}
}

func TestUpdateArchivematicaMETS(t *testing.T) {
	source := os.Getenv("BAGIT_ARCHIVEMATICA_AIP")
	if source == "" {
		t.Skip("set BAGIT_ARCHIVEMATICA_AIP to the Storage Service AIP fixture")
	}
	sourceFS := os.DirFS(source)
	bag, err := bagit.Open(sourceFS)
	assert.NilError(t, err)
	baseline, err := bag.SnapshotForUpdate(t.Context())
	assert.NilError(t, err)
	working := filepath.Join(t.TempDir(), "working")
	assert.NilError(t, bag.Extract(t.Context(), working))
	paths, err := fs.Glob(sourceFS, "data/METS.*.xml")
	assert.NilError(t, err)
	assert.Equal(t, len(paths), 1)
	name := paths[0]
	original, err := fs.ReadFile(sourceFS, name)
	assert.NilError(t, err)
	data := append(original, []byte("\n<!-- Test update -->\n")...)
	root, err := os.OpenRoot(working)
	assert.NilError(t, err)
	t.Cleanup(func() { assert.NilError(t, root.Close()) })
	assert.NilError(t, root.WriteFile(filepath.FromSlash(name), data, 0o600))
	assert.NilError(t, baseline.Update(t.Context(), working, bagit.Changes{Replaced: paths}, bagit.UpdateOptions{}))
	updated, err := bagit.Open(os.DirFS(working))
	assert.NilError(t, err)
	assert.NilError(t, updated.Verify(t.Context()))
	assert.NilError(t, bag.Verify(t.Context()))
	if python := os.Getenv("BAGIT_PYTHON"); python != "" {
		runBagitPython(t, python, `import bagit, sys; bagit.Bag(sys.argv[1]).validate()`, working)
	}
}

func TestUpdateRejectsUntouchedCorruption(t *testing.T) {
	baseline, _, working := prepareUpdate(t, "1.0")
	manifest := filepath.Join(working, "manifest-sha256.txt")
	before, err := os.ReadFile(manifest)
	assert.NilError(t, err)
	assert.NilError(t, os.WriteFile(filepath.Join(working, "data", "object.tif"), []byte("corrupt  master"), 0o600))
	err = baseline.Update(t.Context(), working, bagit.Changes{}, bagit.UpdateOptions{
		Metadata: []bagit.MetadataField{{Label: "Contact-Name", Value: "after"}},
	})
	assert.ErrorContains(t, err, "checksum mismatch for \"data/object.tif\"")
	after, err := os.ReadFile(manifest)
	assert.NilError(t, err)
	assert.DeepEqual(t, before, after)
}

func TestUpdateRetriesAfterPartialReplacement(t *testing.T) {
	baseline, original, working := prepareUpdate(t, "1.0")
	badTarget := filepath.Join(working, "tagmanifest-sha256.txt")
	assert.NilError(t, os.Remove(badTarget))
	assert.NilError(t, os.Mkdir(badTarget, 0o700))
	options := bagit.UpdateOptions{Metadata: []bagit.MetadataField{{Label: "Contact-Name", Value: "after"}}}
	err := baseline.Update(t.Context(), working, bagit.Changes{}, options)
	assert.ErrorContains(t, err, "tagmanifest-sha256.txt")
	updated, err := bagit.Open(os.DirFS(working))
	assert.NilError(t, err)
	fields, err := updated.Metadata(t.Context())
	assert.NilError(t, err)
	assert.Equal(t, fields[1].Value, "after")
	assert.ErrorContains(t, updated.Verify(t.Context()), "expected a regular file")
	source, err := bagit.Open(os.DirFS(original))
	assert.NilError(t, err)
	assert.NilError(t, source.Verify(t.Context()))

	assert.NilError(t, os.Remove(badTarget))
	assert.NilError(t, baseline.Update(t.Context(), working, bagit.Changes{}, options))
	assert.NilError(t, updated.Verify(t.Context()))
	expect, err := os.ReadFile(filepath.Join(original, "manifest-sha256.txt"))
	assert.NilError(t, err)
	actual, err := os.ReadFile(filepath.Join(working, "manifest-sha256.txt"))
	assert.NilError(t, err)
	assert.DeepEqual(t, actual, expect)
}

func TestUpdateAddsStrongerManifest(t *testing.T) {
	baseline, _, working := prepareUpdate(t, "1.0")
	options := bagit.UpdateOptions{AddAlgorithms: []string{"sha512"}}
	master := filepath.Join(working, "data", "object.tif")
	assert.NilError(t, os.WriteFile(master, []byte("corrupt  master"), 0o600))
	err := baseline.Update(t.Context(), working, bagit.Changes{}, options)
	assert.ErrorContains(t, err, "checksum mismatch for \"data/object.tif\"")
	_, err = os.Stat(filepath.Join(working, "manifest-sha512.txt"))
	assert.ErrorIs(t, err, fs.ErrNotExist)
	assert.NilError(t, os.WriteFile(master, []byte("original master"), 0o600))
	assert.NilError(t, baseline.Update(t.Context(), working, bagit.Changes{}, options))
	bag, err := bagit.Open(os.DirFS(working))
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	manifests, err := bag.Manifests(t.Context())
	assert.NilError(t, err)
	assert.Equal(t, len(manifests), 4)
	assert.Equal(t, manifests[2].Name, "manifest-sha512.txt")
}

func TestUpdateMetadataOrder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bag")
	assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{}, dir, bagit.CreateOptions{
		Metadata: []bagit.MetadataField{
			{Label: "A", Value: "one"},
			{Label: "B", Value: "two"},
			{Label: "A", Value: "three"},
			{Label: "C", Value: "remove"},
			{Label: "Straße", Value: "old"},
			{Label: "BagIt-Profile-Identifier", Value: "remove"},
			{Label: "Bagİt-Profile-Identifier", Value: "keep"},
		},
	}))
	bag, err := bagit.Open(os.DirFS(dir))
	assert.NilError(t, err)
	baseline, err := bag.SnapshotForUpdate(t.Context())
	assert.NilError(t, err)
	assert.NilError(t, baseline.Update(t.Context(), dir, bagit.Changes{}, bagit.UpdateOptions{
		RemoveMetadata: []string{"c", "BagIt-Profile-Identifier"},
		Metadata: []bagit.MetadataField{
			{Label: "A", Value: "x"},
			{Label: "a", Value: "y"},
			{Label: "A", Value: "z"},
			{Label: "STRASSE", Value: "new"},
			{Label: "D", Value: "1"},
			{Label: "E", Value: "2"},
			{Label: "D", Value: "3"},
		},
	}))
	assert.NilError(t, bag.Verify(t.Context()))
	fields, err := bag.Metadata(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, fields, []bagit.MetadataField{
		{Label: "A", Value: "x"},
		{Label: "B", Value: "two"},
		{Label: "a", Value: "y"},
		{Label: "A", Value: "z"},
		{Label: "STRASSE", Value: "new"},
		{Label: "Bagİt-Profile-Identifier", Value: "keep"},
		{Label: "Payload-Oxum", Value: "0.0"},
		{Label: "D", Value: "1"},
		{Label: "E", Value: "2"},
		{Label: "D", Value: "3"},
	})
}
