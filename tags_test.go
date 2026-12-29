package bagit_test

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
)

func TestLegacyTagSyntax(t *testing.T) {
	files := fstest.MapFS{
		"bagit.txt":         {Data: []byte(strings.Replace(declaration, "1.0", "0.97", 1))},
		"bag-info.txt":      {Data: []byte("\ufeff\n \u00a0Payload-Oxum\u00a0 : 0.1\r\n\nPayload-Oxum: 99.1\r")},
		"manifest-sha1.txt": {Data: []byte("\ufeff# header\r\n\nda39a3ee5e6b4b0d3255bfef95601890afd80709 *./data/a\n")},
		"data/a":            {},
	}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	oxum, err := bag.PayloadOxum(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, oxum, &bagit.PayloadOxum{Files: 1})
}

func TestLegacyPathWhitespace(t *testing.T) {
	const path = "data/objects/slide.tif "
	const uri = "https://example.org/slide.tif"
	digest := sha256.Sum256(nil)
	files := fstest.MapFS{
		"bagit.txt":              {Data: []byte(strings.Replace(declaration, "1.0", "0.97", 1))},
		"manifest-sha256.txt":    {Data: fmt.Appendf(nil, "  # comment\r\n\t%x *./%s\r\n", digest, path)},
		"fetch.txt":              {Data: fmt.Appendf(nil, "  %s - %s\n", uri, path)},
		"tagmanifest-sha256.txt": {Data: fmt.Appendf(nil, "%x  notes.txt\t\n", digest)},
		"notes.txt\t":            {},
		path:                     {},
	}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	entries, err := bag.FetchEntries(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, entries, []bagit.FetchEntry{{URI: uri, Path: path}})

	// Renaming the file without changing its bytes must still break the bag.
	files[strings.TrimSuffix(path, " ")] = files[path]
	delete(files, path)
	assert.ErrorIs(t, bag.CheckCompleteness(t.Context()), bagit.ErrInvalidBag)
	assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrInvalidBag)
}

func TestMalformedTagRecords(t *testing.T) {
	for _, text := range []string{
		"Payload-Oxum: 1.1\n continued\n", "Payload-Oxum: 1.1.1\n",
		"Payload-Oxum: 18446744073709551616.1", ": value",
		"\u00a0Payload-Oxum: 99.1\n", "Payload-Oxum\u00a0: 99.1\n",
	} {
		t.Run(text, func(t *testing.T) {
			files := exampleBag()
			files["bag-info.txt"].Data = []byte(text)
			bag, err := bagit.Open(files)
			assert.NilError(t, err)
			assert.ErrorIs(t, bag.CheckPayloadOxum(t.Context()), bagit.ErrInvalidBag)
			_, err = bag.PayloadOxum(t.Context())
			assert.ErrorIs(t, err, bagit.ErrInvalidBag)
		})
	}
	files := exampleBag()
	files["manifest-sha256.txt"].Data = []byte("# ignored only for legacy bags\n")
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	_, err = bag.Manifests(t.Context())
	assert.ErrorIs(t, err, bagit.ErrInvalidBag)
	files["bagit.txt"].Data = []byte("BagIt-Version: 1.0\nTag-File-Character-Encoding:\n")
	_, err = bagit.Open(files)
	assert.ErrorIs(t, err, bagit.ErrInvalidBag)
}

func TestMetadataContinuation(t *testing.T) {
	const count = 16000
	info := "Note: start\r\n" + strings.Repeat("\t part\r", count) + "Note: next\n  another\nOther: end"
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt":    {Data: []byte(declaration)},
		"bag-info.txt": {Data: []byte(info)},
	})
	assert.NilError(t, err)
	fields, err := bag.Metadata(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, fields, []bagit.MetadataField{
		{Label: "Note", Value: "start" + strings.Repeat("\npart", count)},
		{Label: "Note", Value: "next\nanother"},
		{Label: "Other", Value: "end"},
	})
}

func BenchmarkMetadataContinuations(b *testing.B) {
	for _, n := range []int{2000, 4000, 8000, 16000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			info := []byte("Note: t\n" + strings.Repeat(" x\n", n))
			bag, err := bagit.Open(fstest.MapFS{
				"bagit.txt":    {Data: []byte(declaration)},
				"bag-info.txt": {Data: info},
			})
			assert.NilError(b, err)
			b.SetBytes(int64(len(info)))
			b.ReportAllocs()
			for b.Loop() {
				if _, err := bag.Metadata(b.Context()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestTagFileByteLimit(t *testing.T) {
	const manifest = "manifest-sha256.txt"
	const tag = "tagmanifest-sha256.txt"
	const size = 201
	pad := func(line string) []byte {
		return []byte(strings.Replace(line, " ", strings.Repeat(" ", size-len(line)+1), 1))
	}
	payload := []byte(strings.Repeat("large file", 100))
	files := fstest.MapFS{
		"bagit.txt":    {Data: []byte(declaration)},
		"data/a":       {Data: payload},
		manifest:       {Data: pad(fmt.Sprintf("%x data/a\n", sha256.Sum256(payload)))},
		"fetch.txt":    {Data: pad("https://example.org/a - data/a\n")},
		"bag-info.txt": {Data: []byte("Note: " + strings.Repeat("é", (size-7)/2) + "\n")},
		"custom.txt":   {Data: payload},
	}
	files[tag] = &fstest.MapFile{Data: pad(fmt.Sprintf("%x %s\n%x custom.txt\n", sha256.Sum256(files[manifest].Data), manifest, sha256.Sum256(payload)))}
	_, err := bagit.OpenWithOptions(files, bagit.OpenOptions{MaxTagFileBytes: -1})
	assert.ErrorIs(t, err, fs.ErrInvalid)
	for _, name := range []string{"bagit.txt", "bag-info.txt", "fetch.txt", manifest, tag} {
		t.Run(name, func(t *testing.T) {
			original := files[name].Data
			t.Cleanup(func() { files[name].Data = original })
			opts := bagit.OpenOptions{MaxTagFileBytes: int64(len(original))}
			bag, err := bagit.OpenWithOptions(files, opts)
			assert.NilError(t, err)
			if name != "bagit.txt" {
				assert.NilError(t, bag.Verify(t.Context()))
			}
			// A byte beyond the limit cannot be mistaken for EOF after a valid record.
			files[name].Data = append(files[name].Data, 'x')
			bag, err = bagit.OpenWithOptions(files, opts)
			if err == nil {
				err = bag.Verify(t.Context())
			}
			assert.ErrorIs(t, err, bagit.ErrTagFileTooLarge)
			assert.Assert(t, !errors.Is(err, bagit.ErrInvalidBag))
			var detail *bagit.BagError
			assert.Assert(t, errors.As(err, &detail))
			assert.Equal(t, detail.Path, name)
		})
	}
}

func TestDefaultDeclarationLimit(t *testing.T) {
	content := strings.Replace(declaration, "1.0", strings.Repeat(" ", 64<<10)+"0.97", 1)
	files := fstest.MapFS{"bagit.txt": {Data: []byte(content)}}
	_, err := bagit.Open(files)
	assert.ErrorIs(t, err, bagit.ErrTagFileTooLarge)
	_, err = bagit.OpenWithOptions(files, bagit.OpenOptions{MaxTagFileBytes: int64(len(content))})
	assert.NilError(t, err)
}

func TestUpdateRespectsTagFileLimit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bag")
	assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{}, dir, bagit.CreateOptions{TagAlgorithms: []string{}}))
	bag, err := bagit.OpenWithOptions(os.DirFS(dir), bagit.OpenOptions{MaxTagFileBytes: 100})
	assert.NilError(t, err)
	baseline, err := bag.SnapshotForUpdate(t.Context())
	assert.NilError(t, err)
	err = baseline.Update(t.Context(), dir, bagit.Changes{}, bagit.UpdateOptions{
		Metadata: []bagit.MetadataField{{Label: "Note", Value: strings.Repeat("x", 100)}},
	})
	assert.ErrorIs(t, err, bagit.ErrTagFileTooLarge)
	assert.NilError(t, bag.Verify(t.Context()))
}

func TestFetchURIs(t *testing.T) {
	for _, tc := range []struct {
		uri   string
		valid bool
	}{
		{"https://example.org/%25?q=%2F", true},
		{"file:///path/to/file", true},
		{"https://[::1]:8080/a", true},
		{"urn:example:a", true},
		{"a/b", false},
		{"https://example.org/a?x=%ZZ", false},
		{"urn:example:%", false},
		{"https://example.org/a#section", false},
		{"https://example.org/a\\b", false},
		{"https://example.org/über", false},
		{"https://example.org/<x>", false},
	} {
		t.Run(tc.uri, func(t *testing.T) {
			files := exampleBag()
			files["fetch.txt"] = &fstest.MapFile{Data: []byte(tc.uri + " - data/hello.txt\n")}
			bag, err := bagit.Open(files)
			assert.NilError(t, err)
			fetch, err := bag.FetchEntries(t.Context())
			if tc.valid {
				assert.NilError(t, err)
				assert.Equal(t, fetch[0].URI, tc.uri)
				assert.NilError(t, bag.Verify(t.Context()))
			} else {
				assert.ErrorIs(t, err, bagit.ErrInvalidBag)
				assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrInvalidBag)
			}
		})
	}
}
