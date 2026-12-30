package bagit_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
)

const declaration = "BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n"

func exampleBag() fstest.MapFS {
	const payload = "hello"
	sha256Manifest := fmt.Sprintf("%X  data/hello.txt\n", sha256.Sum256([]byte(payload)))
	sha512Manifest := fmt.Sprintf("%x\tdata/hello.txt\n", sha512.Sum512([]byte(payload)))
	info := "Contact-Name: Jane Doe\nPayload-Oxum: 5.1\n"
	tags := fmt.Sprintf("%x bagit.txt\n%x bag-info.txt\n%x manifest-sha256.txt\n%x manifest-sha512.txt\n",
		sha256.Sum256([]byte(declaration)), sha256.Sum256([]byte(info)),
		sha256.Sum256([]byte(sha256Manifest)), sha256.Sum256([]byte(sha512Manifest)))
	return fstest.MapFS{
		"bagit.txt":              {Data: []byte(declaration)},
		"bag-info.txt":           {Data: []byte(info)},
		"data/hello.txt":         {Data: []byte(payload)},
		"manifest-sha256.txt":    {Data: []byte(sha256Manifest)},
		"manifest-sha512.txt":    {Data: []byte(sha512Manifest)},
		"tagmanifest-sha256.txt": {Data: []byte(tags)},
	}
}

func TestVerifyFilesystem(t *testing.T) {
	files := exampleBag()
	wrapped := make(fstest.MapFS, len(files))
	for name, file := range files {
		wrapped["bag/"+name] = file
	}
	var buf bytes.Buffer
	archive := zip.NewWriter(&buf)
	if err := archive.AddFS(wrapped); err != nil {
		t.Fatal(err)
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	zipped, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	zipBag, err := fs.Sub(zipped, "bag")
	if err != nil {
		t.Fatal(err)
	}
	for name, fsys := range map[string]fs.FS{"map": files, "wrapped ZIP": zipBag} {
		t.Run(name, func(t *testing.T) {
			bag, err := bagit.Open(fsys)
			if err != nil {
				t.Fatal(err)
			}
			if err := bag.CheckCompleteness(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := bag.Verify(t.Context()); err != nil {
				t.Fatal(err)
			}
			payload, err := bag.Payload()
			if err != nil {
				t.Fatal(err)
			}
			got, err := fs.ReadFile(payload, "hello.txt")
			if err != nil || string(got) != "hello" {
				t.Fatalf("read payload = %q, %v", got, err)
			}
		})
	}
}

func TestZIPRejectsImpossibleSizes(t *testing.T) {
	// A ZIP64 header can claim a size that does not fit in FileInfo.Size.
	// The archive itself contains only a few bytes.
	for _, entry := range []string{"bagit.txt", "data/hello.txt"} {
		t.Run(entry, func(t *testing.T) {
			files := exampleBag()
			delete(files, entry)
			var data bytes.Buffer
			output := zip.NewWriter(&data)
			assert.NilError(t, output.AddFS(files))
			_, err := output.CreateRaw(&zip.FileHeader{Name: entry, Method: zip.Store, UncompressedSize64: ^uint64(0)})
			assert.NilError(t, err)
			assert.NilError(t, output.Close())
			archive, err := zip.NewReader(bytes.NewReader(data.Bytes()), int64(data.Len()))
			assert.NilError(t, err)
			bag, err := bagit.Open(archive)
			if entry == "bagit.txt" {
				assert.ErrorIs(t, err, io.ErrUnexpectedEOF)
				return
			}
			assert.NilError(t, err)
			assert.ErrorIs(t, bag.CheckPayloadOxum(t.Context()), bagit.ErrInvalidSourcePath)
			assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrInvalidSourcePath)
		})
	}
}

func TestCheckPayloadOxumSizeLimit(t *testing.T) {
	// Two ZIP64 entries can claim all but one byte of the Payload-Oxum
	// range without either exceeding the limit of FileInfo.Size.
	for _, tc := range []struct {
		name, extra, oxum string
		want              error
	}{
		{name: "maximum", extra: "a", oxum: "18446744073709551615.3"},
		{name: "overflow", extra: "ab", oxum: "0.3", want: bagit.ErrInvalidSourcePath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data bytes.Buffer
			output := zip.NewWriter(&data)
			assert.NilError(t, output.AddFS(fstest.MapFS{
				"bagit.txt":    {Data: []byte(declaration)},
				"bag-info.txt": {Data: []byte("Payload-Oxum: " + tc.oxum + "\n")},
				"data/extra":   {Data: []byte(tc.extra)},
			}))
			for _, name := range []string{"data/a", "data/b"} {
				_, err := output.CreateRaw(&zip.FileHeader{Name: name, Method: zip.Store, UncompressedSize64: math.MaxInt64})
				assert.NilError(t, err)
			}
			assert.NilError(t, output.Close())
			archive, err := zip.NewReader(bytes.NewReader(data.Bytes()), int64(data.Len()))
			assert.NilError(t, err)
			bag, err := bagit.Open(archive)
			assert.NilError(t, err)
			assert.ErrorIs(t, bag.CheckPayloadOxum(t.Context()), tc.want)
		})
	}
}

func TestCompletenessDoesNotVerifyChecksums(t *testing.T) {
	for _, path := range []string{"data/hello.txt", "bag-info.txt"} {
		t.Run(path, func(t *testing.T) {
			files := exampleBag()
			if path == "data/hello.txt" {
				files[path].Data = []byte("HELLO")
			} else {
				files[path].Data = []byte("Contact-Name: John Doe\nPayload-Oxum: 5.1\n")
			}
			bag, err := bagit.Open(files)
			if err != nil {
				t.Fatal(err)
			}
			if err := bag.CheckCompleteness(t.Context()); err != nil {
				t.Fatal(err)
			}
			var mismatch *bagit.ChecksumError
			if err := bag.Verify(t.Context()); !errors.As(err, &mismatch) || mismatch.Path != path {
				t.Fatalf("Verify() = %v, want checksum mismatch for %s", err, path)
			}
		})
	}
}

func TestVerifyChecksumsAcrossFiles(t *testing.T) {
	const path = "data/second.txt"
	const manifest = "manifest-sha512.txt"
	files := exampleBag()
	delete(files, "bag-info.txt")
	delete(files, "tagmanifest-sha256.txt")
	data := []byte("second file")
	files[path] = &fstest.MapFile{Data: data}
	files["manifest-sha256.txt"].Data = fmt.Appendf(files["manifest-sha256.txt"].Data, "%x %s\n", sha256.Sum256(data), path)
	firstEntry := files[manifest].Data
	actual := fmt.Sprintf("%x", sha512.Sum512(data))
	files[manifest].Data = fmt.Appendf(firstEntry, "%s %s\n", actual, path)
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))

	expected := fmt.Sprintf("%x", sha512.Sum512([]byte("different contents")))
	files[manifest].Data = fmt.Appendf(firstEntry, "%s %s\n", expected, path)
	var mismatch *bagit.ChecksumError
	assert.Assert(t, errors.As(bag.Verify(t.Context()), &mismatch))
	assert.DeepEqual(t, mismatch, &bagit.ChecksumError{Manifest: manifest, Algorithm: "sha512", Path: path, Expected: expected, Actual: actual})
}

func TestSplitManifestsByVersion(t *testing.T) {
	files := exampleBag()
	delete(files, "tagmanifest-sha256.txt")
	delete(files, "bag-info.txt")
	files["data/second.txt"] = &fstest.MapFile{Data: []byte("second")}
	files["manifest-sha512.txt"].Data = fmt.Appendf(nil, "%x data/second.txt\n", sha512.Sum512([]byte("second")))
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	const missing = `manifest-sha256.txt: missing entry for "data/second.txt"`
	assert.ErrorContains(t, bag.CheckCompleteness(t.Context()), missing)
	assert.ErrorContains(t, bag.Verify(t.Context()), missing)

	files["bagit.txt"].Data = []byte(strings.Replace(declaration, "1.0", "0.97", 1))
	bag, err = bagit.Open(files)
	assert.NilError(t, err)
	assert.NilError(t, bag.CheckCompleteness(t.Context()))
	assert.NilError(t, bag.Verify(t.Context()))
}

func TestVerifyEscapedPaths(t *testing.T) {
	manifest := fmt.Sprintf("%x data/a%%250A%%0d%%0A b \r", sha256.Sum256(nil))
	files := fstest.MapFS{
		"bagit.txt":           {Data: []byte(declaration)},
		"data/a%0A\r\n b ":    {},
		"manifest-sha256.txt": {Data: []byte(manifest)},
	}
	bag, err := bagit.Open(files)
	if err != nil {
		t.Fatal(err)
	}
	if err := bag.Verify(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyOptionalTagFiles(t *testing.T) {
	tests := []struct {
		name string
		path string
		text string
		want string
	}{
		{name: "file list", path: "manifest-file-list.txt", text: "hello.txt\n"},
		{name: "empty algorithm name", path: "manifest-.txt"},
		{name: "present fetch payload", path: "fetch.txt", text: "https://example.com/hello 5 data/hello.txt\n"},
		{name: "missing fetch payload", path: "fetch.txt", text: "https://example.com/other - data/other.txt\n", want: "is not a payload file in the bag"},
		{name: "invalid fetch size", path: "fetch.txt", text: "https://example.com/hello +5 data/hello.txt\n", want: "invalid file size"},
		{name: "wrong oxum", path: "bag-info.txt", text: "Payload-Oxum: 6.1\n", want: "expected 6.1, found 5.1"},
		{name: "repeated oxum", path: "bag-info.txt", text: "Payload-Oxum: 5.1\npayload-oxum: 5.1\n", want: "duplicate Payload-Oxum"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			files := exampleBag()
			delete(files, "tagmanifest-sha256.txt")
			files[tc.path] = &fstest.MapFile{Data: []byte(tc.text)}
			bag, err := bagit.Open(files)
			if err != nil {
				t.Fatal(err)
			}
			err = bag.Verify(t.Context())
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Verify() = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestManifestCopiesAreTagFiles(t *testing.T) {
	files := exampleBag()
	files["manifest-sha256 (1).txt"] = &fstest.MapFile{Data: files["manifest-sha256.txt"].Data}
	const note = "tagmanifest-original copy.txt"
	files[note] = &fstest.MapFile{Data: []byte("original checksums")}
	tag := files["tagmanifest-sha256.txt"]
	tag.Data = fmt.Appendf(tag.Data, "%x  %s\n", sha256.Sum256(files[note].Data), note)

	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	manifests, err := bag.Manifests(t.Context())
	assert.NilError(t, err)
	assert.Equal(t, len(manifests), 3)
	assert.NilError(t, bag.CheckCompleteness(t.Context()))
	assert.NilError(t, bag.Verify(t.Context()))

	files[note].Data = []byte("changed")
	mismatch, ok := errors.AsType[*bagit.ChecksumError](bag.Verify(t.Context()))
	assert.Assert(t, ok)
	assert.Equal(t, mismatch.Path, note)
}

func TestLegacyTagManifests(t *testing.T) {
	const tag = "tagmanifest-sha256.txt"
	for _, version := range []string{"0.93", "0.94", "0.95", "0.96", "0.97"} {
		t.Run(version, func(t *testing.T) {
			// A legacy tag manifest need not cover the payload manifest.
			files := fstest.MapFS{
				"bagit.txt":           {Data: []byte(strings.Replace(declaration, "1.0", version, 1))},
				"data":                {Mode: fs.ModeDir},
				"manifest-sha256.txt": {},
				"note.txt":            {},
				tag:                   {Data: fmt.Appendf(nil, "%x note.txt\n", sha256.Sum256(nil))},
			}
			bag, err := bagit.OpenWithOptions(files, bagit.OpenOptions{MaxTagFileBytes: int64(len(files[tag].Data))})
			assert.NilError(t, err)
			assert.NilError(t, bag.Verify(t.Context()))

			files["note.txt"].Data = []byte("changed")
			assert.NilError(t, bag.CheckCompleteness(t.Context()))
			mismatch, ok := errors.AsType[*bagit.ChecksumError](bag.Verify(t.Context()))
			assert.Assert(t, ok)
			assert.Equal(t, mismatch.Path, "note.txt")
			report, err := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{})
			assert.NilError(t, err)
			assert.Assert(t, !report.OK())
			assert.DeepEqual(t, report.Mismatches.Examples, []bagit.ChecksumError{*mismatch})
			assert.ErrorIs(t, bag.ExtractPayload(t.Context(), filepath.Join(t.TempDir(), "payload")), bagit.ErrInvalidBag)

			delete(files, "note.txt")
			assert.ErrorIs(t, bag.CheckCompleteness(t.Context()), fs.ErrNotExist)
			files[tag].Data = bytes.Repeat([]byte{'#'}, len(files[tag].Data)+1)
			assert.ErrorIs(t, bag.CheckCompleteness(t.Context()), bagit.ErrTagFileTooLarge)
			files[tag].Data = []byte("bad checksum\n")
			assert.ErrorIs(t, bag.CheckCompleteness(t.Context()), bagit.ErrInvalidBag)
		})
	}
}

func TestBagItConformance(t *testing.T) {
	suite := os.Getenv("BAGIT_CONFORMANCE_DIR")
	if suite == "" {
		t.Skip("set BAGIT_CONFORMANCE_DIR to a checkout of the BagIt conformance suite")
	}
	for _, version := range []string{"v0.93", "v0.94", "v0.95", "v0.96", "v0.97", "v1.0"} {
		t.Run(version+"/valid", func(t *testing.T) {
			verifyConformanceFixtures(t, filepath.Join(suite, version, "valid"), true)
		})
		if version == "v0.97" || version == "v1.0" {
			t.Run(version+"/invalid", func(t *testing.T) {
				verifyConformanceFixtures(t, filepath.Join(suite, version, "invalid"), false)
			})
		}
	}
	// These are invalid bag-relative paths regardless of the host OS.
	for _, platform := range []string{"linux-only", "windows-only"} {
		t.Run("v0.97/"+platform, func(t *testing.T) {
			verifyConformanceFixtures(t, filepath.Join(suite, "v0.97", platform), false)
		})
	}
}

func verifyConformanceFixtures(t *testing.T, dir string, valid bool) {
	t.Helper()
	count := 0
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		count++
		t.Run(entry.Name(), func(t *testing.T) {
			bag, err := bagit.Open(os.DirFS(filepath.Join(dir, entry.Name())))
			if err == nil {
				err = bag.Verify(t.Context())
				report, reportErr := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{MaxExamples: 1})
				if report.OK() != valid {
					t.Fatalf("report returned %+v, %v, want valid=%t", report, reportErr, valid)
				}
			}
			if (err == nil) != valid {
				t.Fatalf("verification returned %v, want valid=%t", err, valid)
			}
		})
	}
	if count == 0 {
		t.Fatalf("no conformance fixtures in %s", dir)
	}
}

func TestArchivematicaAIP(t *testing.T) {
	for _, env := range []string{"BAGIT_ARCHIVEMATICA_AIP", "BAGIT_ARCHIVEMATICA_EXTRACTED_AIP"} {
		t.Run(env, func(t *testing.T) {
			path := os.Getenv(env)
			if path == "" {
				t.Skipf("set %s to the Storage Service AIP fixture directory", env)
			}
			bag, err := bagit.Open(os.DirFS(path))
			if err != nil {
				t.Fatal(err)
			}
			if err := bag.Verify(t.Context()); err != nil {
				t.Fatal(err)
			}
			if err := bag.Extract(t.Context(), filepath.Join(t.TempDir(), "aip")); err != nil {
				t.Fatal(err)
			}
		})
	}
}
