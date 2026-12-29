package bagit_test

import (
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
)

func TestBagitPythonInteroperability(t *testing.T) {
	python := os.Getenv("BAGIT_PYTHON")
	if python == "" {
		t.Skip("set BAGIT_PYTHON to a Python interpreter with the pinned bagit-python installed")
	}
	const name = "中文.txt"
	pythonBag := t.TempDir()
	assert.NilError(t, os.WriteFile(filepath.Join(pythonBag, name), []byte("python"), 0o600))
	runBagitPython(t, python, `import bagit, sys; bagit.make_bag(sys.argv[1], checksums=["sha256", "sha512"], processes=1)`, pythonBag)
	bag, err := bagit.Open(os.DirFS(pythonBag))
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	t.Run("Python transfer with literal percent signs", func(t *testing.T) {
		// The Python writer leaves percent signs unescaped, even when the
		// filename looks like an encoded path to a BagIt 1.0 reader.
		dir := t.TempDir()
		const changed = "objects/100%25 complete.txt"
		assert.NilError(t, os.CopyFS(dir, fstest.MapFS{
			changed:                     {Data: []byte("good")},
			"objects/100% complete.txt": {Data: []byte("other")},
		}))
		runBagitPython(t, python, `import bagit, sys
bagit.make_bag(sys.argv[1], checksums=["sha256", "sha512"], processes=1).validate()
`, dir)
		source := os.DirFS(dir)
		strict, err := bagit.Open(source)
		assert.NilError(t, err)
		assert.ErrorIs(t, strict.CheckCompleteness(t.Context()), bagit.ErrInvalidBag)

		bag, err := bagit.OpenWithOptions(source, bagit.OpenOptions{PathEscaping: bagit.PathEscapingLineBreaksOnly})
		assert.NilError(t, err)
		assert.NilError(t, bag.Verify(t.Context()))
		assert.NilError(t, os.WriteFile(filepath.Join(dir, "data", changed), []byte("edit"), 0o600))
		assert.NilError(t, bag.CheckCompleteness(t.Context()))
		report, err := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{})
		assert.NilError(t, err)
		assert.Equal(t, report.Mismatches.Count, 2)
		assert.Equal(t, len(report.Mismatches.Examples), 2)
		for _, mismatch := range report.Mismatches.Examples {
			assert.Equal(t, mismatch.Path, "data/"+changed)
		}
		checkPythonValidity(t, python, dir, false)
	})
	for _, version := range []string{"0.97", "1.0"} {
		t.Run(version, func(t *testing.T) {
			destination := filepath.Join(t.TempDir(), "go")
			assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{name: {Data: []byte("go")}}, destination, bagit.CreateOptions{Version: version}))
			runBagitPython(t, python, `import bagit, sys; bagit.Bag(sys.argv[1]).validate()`, destination)
		})
	}
}

func runBagitPython(t *testing.T, python, script, path string) {
	t.Helper()
	// #nosec G204 G702 -- The test runner selects BAGIT_PYTHON. Only test code supplies the script.
	command := exec.CommandContext(t.Context(), python, "-B", "-c", script, path)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("bagit-python: %v\n%s", err, output)
	}
}

func TestTransferWithoutOxum(t *testing.T) {
	// Transfer bundlers use the manifest paths after checking completeness.
	// Splitting on every space would collapse both entries to the same name.
	const first = "data/objects/Landing zone.jpg"
	const second = "data/objects/Landing strip.jpg"
	for _, version := range []string{"0.97", "1.0"} {
		t.Run(version, func(t *testing.T) {
			digest := sha256.Sum256([]byte("image"))
			files := fstest.MapFS{
				"bagit.txt":           {Data: []byte(strings.Replace(declaration, "1.0", version, 1))},
				"bag-info.txt":        {Data: []byte("Bagging-Date: 2013-03-27\n")},
				"manifest-sha256.txt": {Data: fmt.Appendf(nil, "%x  %s\n%x  %s\n", digest, first, digest, second)},
				first:                 {Data: []byte("image")},
				second:                {Data: []byte("image")},
			}
			bag, err := bagit.Open(files)
			assert.NilError(t, err)
			assert.NilError(t, bag.CheckCompleteness(t.Context()))
			assert.NilError(t, bag.Verify(t.Context()))
			manifests, err := bag.Manifests(t.Context())
			assert.NilError(t, err)
			assert.Equal(t, len(manifests), 1)
			assert.Equal(t, len(manifests[0].Entries), 2)
			assert.Equal(t, manifests[0].Entries[0].Path, first)
			assert.Equal(t, manifests[0].Entries[1].Path, second)

			delete(files, second)
			assert.ErrorIs(t, bag.CheckCompleteness(t.Context()), bagit.ErrInvalidBag)
		})
	}
}

func TestBagIt10ReaderPolicies(t *testing.T) {
	const payload = "hello"
	const manifest = "manifest-sha256.txt"
	const metadata = "bag-info.txt"
	const fetch = "fetch.txt"
	const presentFetch = "https://example.org/hello - data/hello.txt\n"
	const missingFetch = "https://example.org/missing - data/missing.txt\n"
	digest := sha256.Sum256([]byte(payload))
	entry := fmt.Sprintf("%x data/hello.txt\n", digest)

	cases := []struct {
		name           string
		payloadPath    string
		overrides      map[string]string
		strict         bool
		combined       bool
		lineBreaksOnly bool
		python         bool
	}{
		{
			name: "declaration spacing", python: true,
			overrides: map[string]string{"bagit.txt": strings.Replace(declaration, "Version: ", "Version:\t", 1)},
		},
		{
			name: "manifest BOM", python: true,
			overrides: map[string]string{manifest: "\ufeff" + entry},
		},
		{
			name: "metadata BOM with incorrect Oxum", python: true,
			overrides: map[string]string{metadata: "\ufeffPayload-Oxum: 99.1\n"},
		},
		{
			name:      "fetch BOM",
			overrides: map[string]string{fetch: "\ufeff" + presentFetch},
		},
		{
			name: "metadata without separator space", python: true,
			overrides: map[string]string{metadata: "Contact-Name:Alice\n"},
		},
		{
			name: "duplicate Oxum", python: true,
			overrides: map[string]string{metadata: "Payload-Oxum: 5.1\nPayload-Oxum: 99.1\n"},
		},
		{
			name: "manifest comments", python: true,
			overrides: map[string]string{manifest: "# comment\n" + entry},
		},
		{
			name: "manifest binary marker", python: true,
			overrides: map[string]string{manifest: fmt.Sprintf("%x *data/hello.txt\n", digest)},
		},
		{
			name: "manifest path with leading dot slash", python: true,
			overrides: map[string]string{manifest: fmt.Sprintf("%x ./data/hello.txt\n", digest)},
		},
		{
			name: "raw percent sign", payloadPath: "data/100%.txt", lineBreaksOnly: true, python: true,
		},
		{
			name: "escaped percent sign", payloadPath: "data/100%.txt", strict: true, combined: true,
			overrides: map[string]string{manifest: fmt.Sprintf("%x data/100%%25.txt\n", digest)},
		},
		{
			name: "combined payload manifest coverage", combined: true, python: true,
			overrides: map[string]string{
				"data/second.txt":     payload,
				"manifest-sha512.txt": fmt.Sprintf("%x data/second.txt\n", sha512.Sum512([]byte(payload))),
			},
		},
		{
			name: "fetch target omitted from one of several payload manifests", python: true,
			overrides: map[string]string{
				fetch:                 presentFetch,
				"data/second.txt":     payload,
				"manifest-sha512.txt": fmt.Sprintf("%x data/second.txt\n", sha512.Sum512([]byte(payload))),
			},
		},
		{
			name: "tag manifest omits a payload manifest", python: true,
			overrides: map[string]string{
				"tagmanifest-sha256.txt": fmt.Sprintf("%x bagit.txt\n", sha256.Sum256([]byte(declaration))),
			},
		},
		{
			name: "outstanding fetch omitted from payload manifest", python: true,
			overrides: map[string]string{fetch: missingFetch},
		},
		{
			name: "outstanding fetch listed in payload manifest",
			overrides: map[string]string{
				fetch:    missingFetch,
				manifest: entry + fmt.Sprintf("%x data/missing.txt\n", digest),
			},
		},
		{
			name: "malformed manifest line", python: true,
			overrides: map[string]string{manifest: "malformed\n" + entry},
		},
		{
			name: "manifest truncated after final checksum", python: true,
			overrides: map[string]string{manifest: entry + fmt.Sprintf("%x", digest)},
		},
	}

	python := os.Getenv("BAGIT_PYTHON")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := tc.payloadPath
			if path == "" {
				path = "data/hello.txt"
			}
			files := fstest.MapFS{
				"bagit.txt": {Data: []byte(declaration)},
				path:        {Data: []byte(payload)},
				manifest:    {Data: fmt.Appendf(nil, "%x %s\n", digest, path)},
			}
			for name, contents := range tc.overrides {
				files[name] = &fstest.MapFile{Data: []byte(contents)}
			}
			t.Run("default", func(t *testing.T) {
				checkBagIt10Behavior(t, files, bagit.OpenOptions{}, tc.strict)
			})
			t.Run("combined payload coverage", func(t *testing.T) {
				checkBagIt10Behavior(t, files, bagit.OpenOptions{PayloadCoverage: bagit.PayloadCoverageCombined}, tc.combined)
			})
			t.Run("line break escaping only", func(t *testing.T) {
				checkBagIt10Behavior(t, files, bagit.OpenOptions{PathEscaping: bagit.PathEscapingLineBreaksOnly}, tc.lineBreaksOnly)
			})
			if python != "" {
				t.Run("pinned Python", func(t *testing.T) {
					directory := t.TempDir()
					assert.NilError(t, os.CopyFS(directory, files))
					checkPythonValidity(t, python, directory, tc.python)
				})
			}
		})
	}
}

func checkPythonValidity(t *testing.T, python, directory string, valid bool) {
	t.Helper()
	want := "False"
	if valid {
		want = "True"
	}
	runBagitPython(t, python, fmt.Sprintf(`import bagit, sys
try:
    valid = bagit.Bag(sys.argv[1]).validate()
except bagit.BagError:
    valid = False
assert valid is %s, f"unexpected validation result: {valid}"
`, want), directory)
}

func TestLegacyWarnings(t *testing.T) {
	suite := os.Getenv("BAGIT_CONFORMANCE_DIR")
	if suite == "" {
		t.Skip("set BAGIT_CONFORMANCE_DIR to the BagIt conformance suite")
	}
	for _, tc := range []struct {
		name  string
		valid bool
	}{
		{"duplicate-file-with-different-case", false},
		{"made-with-md5sum-tools", true},
		{"relative-path", true},
		{"same-filename-listed-twice-with-different-normalization", false},
		{"same-filename-listed-twice-with-the-same-hash", true},
		{"special-system-files", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(suite, "v0.97", "warning", tc.name)
			bag, err := bagit.Open(os.DirFS(dir))
			assert.NilError(t, err)
			err = bag.Verify(t.Context())
			assert.Equal(t, err == nil, tc.valid, "validation returned %v", err)
			if tc.name == "same-filename-listed-twice-with-different-normalization" {
				// Python can open both spellings on a normalizing filesystem.
				// The Go reader requires a one-to-one match on every platform.
				assert.ErrorIs(t, err, bagit.ErrAmbiguousPath)
				return
			}
			if python := os.Getenv("BAGIT_PYTHON"); python != "" {
				checkPythonValidity(t, python, dir, tc.valid)
			}
		})
	}
}

func TestCreatePathEscaping(t *testing.T) {
	for _, tc := range []struct {
		name, version string
		escaping      bagit.PathEscaping
		percent       string
	}{
		{"RFC default", "1.0", bagit.PathEscapingByVersion, "%25"},
		{"Python compatibility", "1.0", bagit.PathEscapingLineBreaksOnly, "%"},
		{"legacy default", "0.97", bagit.PathEscapingByVersion, "%"},
		{"legacy with RFC escaping", "0.97", bagit.PathEscapingRFC8493, "%25"},
	} {
		for _, inPlace := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/in-place=%t", tc.name, inPlace), func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "bag")
				source := fstest.MapFS{"100%.txt": {Data: []byte("complete")}}
				opts := bagit.CreateOptions{
					Version: tc.version, PathEscaping: tc.escaping,
					TagFiles: fstest.MapFS{"50%.txt": {Data: []byte("tag")}},
				}
				if inPlace {
					assert.NilError(t, os.CopyFS(dir, source))
					assert.NilError(t, bagit.CreateInPlace(t.Context(), dir, opts))
				} else {
					assert.NilError(t, bagit.Create(t.Context(), source, dir, opts))
				}
				bag, err := bagit.OpenWithOptions(os.DirFS(dir), bagit.OpenOptions{PathEscaping: tc.escaping})
				assert.NilError(t, err)
				assert.NilError(t, bag.Verify(t.Context()))
				manifest, err := os.ReadFile(filepath.Join(dir, "manifest-sha512.txt"))
				assert.NilError(t, err)
				assert.Assert(t, strings.Contains(string(manifest), " data/100"+tc.percent+".txt\n"))
				tags, err := os.ReadFile(filepath.Join(dir, "tagmanifest-sha512.txt"))
				assert.NilError(t, err)
				assert.Assert(t, strings.Contains(string(tags), " 50"+tc.percent+".txt\n"))
				if python := os.Getenv("BAGIT_PYTHON"); python != "" && !inPlace {
					checkPythonValidity(t, python, dir, tc.percent == "%")
				}
			})
		}
	}
}

func TestCreateRejectsUnrepresentablePaths(t *testing.T) {
	dir := t.TempDir()
	opts := bagit.CreateOptions{PathEscaping: bagit.PathEscaping(255)}
	assert.ErrorIs(t, bagit.Create(t.Context(), fstest.MapFS{}, filepath.Join(dir, "bag"), opts), fs.ErrInvalid)
	assert.ErrorIs(t, bagit.CreateInPlace(t.Context(), dir, opts), fs.ErrInvalid)
	for _, name := range []string{"literal%0D", "literal%0a"} {
		t.Run(name, func(t *testing.T) {
			opts := bagit.CreateOptions{PathEscaping: bagit.PathEscapingLineBreaksOnly}
			dir := filepath.Join(t.TempDir(), "bag")
			files := fstest.MapFS{name: {Data: []byte("original")}}
			assert.ErrorIs(t, bagit.Create(t.Context(), files, dir, opts), bagit.ErrInvalidSourcePath)
			_, err := os.Stat(dir)
			assert.ErrorIs(t, err, fs.ErrNotExist)
			assert.NilError(t, os.CopyFS(dir, files))
			assert.ErrorIs(t, bagit.CreateInPlace(t.Context(), dir, opts), bagit.ErrInvalidSourcePath)
			data, err := os.ReadFile(filepath.Join(dir, name))
			assert.NilError(t, err)
			assert.Equal(t, string(data), "original")
		})
	}
}

func TestCreateChecksFetchWithSelectedEscaping(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bag")
	files := fstest.MapFS{"100%": {}}
	opts := bagit.CreateOptions{
		TagFiles: fstest.MapFS{"fetch.txt": {Data: []byte("https://example.org/file - data/100%\n")}},
	}
	assert.ErrorIs(t, bagit.Create(t.Context(), files, dir, opts), bagit.ErrInvalidBag)
	opts.PathEscaping = bagit.PathEscapingLineBreaksOnly
	assert.NilError(t, bagit.Create(t.Context(), files, dir, opts))
	bag, err := bagit.OpenWithOptions(os.DirFS(dir), bagit.OpenOptions{PathEscaping: opts.PathEscaping})
	assert.NilError(t, err)
	entries, err := bag.FetchEntries(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, entries, []bagit.FetchEntry{{URI: "https://example.org/file", Path: "data/100%"}})
}

func checkBagIt10Behavior(t *testing.T, files fstest.MapFS, opts bagit.OpenOptions, wantValid bool) {
	t.Helper()
	bag, err := bagit.OpenWithOptions(files, opts)
	if err == nil {
		err = bag.Verify(t.Context())
	}
	assert.Equal(t, err == nil, wantValid, "validation returned %v", err)
}

func TestMetadataValueWhitespaceByVersion(t *testing.T) {
	for _, tc := range []struct {
		version string
		want    string
	}{
		{version: "1.0", want: " Alice  "},
		{version: "0.97", want: "Alice"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			files := fstest.MapFS{
				"bagit.txt":    {Data: []byte(strings.Replace(declaration, "1.0", tc.version, 1))},
				"bag-info.txt": {Data: []byte("Contact-Name:  Alice  \n")},
			}
			bag, err := bagit.Open(files)
			assert.NilError(t, err)
			fields, err := bag.Metadata(t.Context())
			assert.NilError(t, err)
			assert.DeepEqual(t, fields, []bagit.MetadataField{{Label: "Contact-Name", Value: tc.want}})
		})
	}
}

func TestFetchPathEscaping(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version string
		escapes bagit.PathEscaping
		want    string
	}{
		{name: "BagIt 1.0 default", version: "1.0", want: "data/100%.txt"},
		{name: "BagIt 0.97 default", version: "0.97", want: "data/100%25.txt"},
		{name: "line breaks for BagIt 1.0", version: "1.0", escapes: bagit.PathEscapingLineBreaksOnly, want: "data/100%25.txt"},
		{name: "RFC escaping for BagIt 0.97", version: "0.97", escapes: bagit.PathEscapingRFC8493, want: "data/100%.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := fstest.MapFS{
				"bagit.txt": {Data: []byte(strings.Replace(declaration, "1.0", tc.version, 1))},
				"fetch.txt": {Data: []byte("https://example.org/file - data/100%25.txt\n")},
			}
			bag, err := bagit.OpenWithOptions(files, bagit.OpenOptions{PathEscaping: tc.escapes})
			assert.NilError(t, err)
			entries, err := bag.FetchEntries(t.Context())
			assert.NilError(t, err)
			assert.DeepEqual(t, entries, []bagit.FetchEntry{{
				URI: "https://example.org/file", Path: tc.want, Outstanding: true,
			}})
		})
	}
}

func TestOpenRejectsUnknownReaderPolicies(t *testing.T) {
	for _, opts := range []bagit.OpenOptions{
		{PayloadCoverage: bagit.PayloadManifestCoverage(255)},
		{PathEscaping: bagit.PathEscaping(255)},
	} {
		_, err := bagit.OpenWithOptions(exampleBag(), opts)
		assert.ErrorIs(t, err, fs.ErrInvalid)
	}
}
