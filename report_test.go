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

func damagedBag() fstest.MapFS {
	s256, s512 := sha256.Sum256(nil), sha512.Sum512(nil)
	payload := fmt.Appendf(nil, "%x data/missing\n%x data/changed\n%x data/partial\n", s256, s256, s256)
	return fstest.MapFS{
		"bagit.txt":              {Data: []byte(declaration)},
		"bag-info.txt":           {Data: []byte("Payload-Oxum: 0.2\n")},
		"data/partial":           {},
		"data/changed":           {Data: []byte("changed")},
		"data/extra":             {},
		"fetch.txt":              {Data: []byte("https://example.org/missing - data/missing\n")},
		"manifest-sha256.txt":    {Data: payload},
		"manifest-sha512.txt":    {Data: fmt.Appendf(nil, "%x data/changed\n%x data/missing\n", s512, s512)},
		"tagmanifest-sha256.txt": {Data: fmt.Appendf(nil, "%x missing-tag\n%x manifest-sha256.txt\n%x bag-info.txt\n", s256, sha256.Sum256(payload), s256)},
	}
}

func TestVerifyWithReport(t *testing.T) {
	files := damagedBag()
	want := bagit.VerificationReport{
		Oxum:       &bagit.OxumMismatch{Expected: bagit.PayloadOxum{Files: 2}, Actual: bagit.PayloadOxum{Bytes: 7, Files: 3}},
		Missing:    bagit.Findings[string]{Count: 2, Examples: []string{"data/missing", "missing-tag"}},
		Unexpected: bagit.Findings[string]{Count: 2, Examples: []string{"data/extra", "data/partial"}},
		MissingEntries: bagit.Findings[bagit.ManifestGap]{Count: 4, Examples: []bagit.ManifestGap{
			{Manifest: "manifest-sha256.txt", Path: "data/extra"},
			{Manifest: "manifest-sha512.txt", Path: "data/extra"},
			{Manifest: "manifest-sha512.txt", Path: "data/partial"},
			{Manifest: "tagmanifest-sha256.txt", Path: "manifest-sha512.txt"},
		}},
		ChecksumsChecked: true,
		Mismatches: bagit.Findings[bagit.ChecksumError]{Count: 3, Examples: []bagit.ChecksumError{
			{Manifest: "tagmanifest-sha256.txt", Algorithm: "sha256", Path: "bag-info.txt", Expected: fmt.Sprintf("%x", sha256.Sum256(nil)), Actual: fmt.Sprintf("%x", sha256.Sum256(files["bag-info.txt"].Data))},
			{Manifest: "manifest-sha256.txt", Algorithm: "sha256", Path: "data/changed", Expected: fmt.Sprintf("%x", sha256.Sum256(nil)), Actual: fmt.Sprintf("%x", sha256.Sum256([]byte("changed")))},
			{Manifest: "manifest-sha512.txt", Algorithm: "sha512", Path: "data/changed", Expected: fmt.Sprintf("%x", sha512.Sum512(nil)), Actual: fmt.Sprintf("%x", sha512.Sum512([]byte("changed")))},
		}},
	}
	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprint(workers), func(t *testing.T) {
			source := &observedFS{FS: files}
			bag, err := bagit.OpenWithOptions(source, bagit.OpenOptions{VerificationWorkers: workers})
			assert.NilError(t, err)
			clear(source.reads)
			report, err := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{})
			assert.NilError(t, err)
			assert.Assert(t, !report.OK())
			assert.DeepEqual(t, *report, want)
			assert.Equal(t, source.reads["data/changed"], 1)
			assert.Equal(t, source.reads["data/extra"], 0)
			assert.Equal(t, source.reads["bag-info.txt"], 1)
			clear(source.reads)
			report, err = bag.VerifyWithReport(t.Context(), bagit.ReportOptions{CompletenessOnly: true})
			assert.NilError(t, err)
			structural := want
			structural.Mismatches = bagit.Findings[bagit.ChecksumError]{}
			structural.ChecksumsChecked = false
			assert.DeepEqual(t, *report, structural)
			assert.Equal(t, source.reads["data/changed"], 0)
			assert.Equal(t, source.reads["data/partial"], 0)
			assert.ErrorContains(t, bag.Verify(t.Context()), "Payload-Oxum")
			for limit := 1; limit <= 5; limit++ {
				report, err = bag.VerifyWithReport(t.Context(), bagit.ReportOptions{MaxExamples: limit})
				assert.NilError(t, err)
				bounded := want
				bounded.Missing.Examples = want.Missing.Examples[:min(limit, 2)]
				bounded.Unexpected.Examples = want.Unexpected.Examples[:min(limit, 2)]
				bounded.MissingEntries.Examples = want.MissingEntries.Examples[:min(limit, 4)]
				bounded.Mismatches.Examples = want.Mismatches.Examples[:min(limit, 3)]
				assert.DeepEqual(t, *report, bounded)
			}
		})
	}
}

func TestIncompleteTransferReport(t *testing.T) {
	// A staged transfer can have a stale manifest and Oxum. Report both
	// sides of the inventory difference even when the totals already fail.
	var manifest strings.Builder
	sum := sha256.Sum256(nil)
	for i := range 1000 {
		fmt.Fprintf(&manifest, "%x  data/missing-%04d\n", sum, i)
	}
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt":           {Data: []byte(declaration)},
		"bag-info.txt":        {Data: []byte("Payload-Oxum: 0.1000\n")},
		"manifest-sha256.txt": {Data: []byte(manifest.String())},
		"data/a file.txt":     {Data: []byte("good")},
		"data/.DS_Store":      {},
	})
	assert.NilError(t, err)
	report, err := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{CompletenessOnly: true, MaxExamples: 10})
	assert.NilError(t, err)
	assert.Assert(t, !report.OK())
	assert.DeepEqual(t, report.Oxum, &bagit.OxumMismatch{
		Expected: bagit.PayloadOxum{Files: 1000},
		Actual:   bagit.PayloadOxum{Bytes: 4, Files: 2},
	})
	assert.Equal(t, report.Missing.Count, 1000)
	assert.Equal(t, len(report.Missing.Examples), 10)
	assert.Equal(t, report.Unexpected.Count, 2)
	assert.DeepEqual(t, report.Unexpected.Examples, []string{"data/.DS_Store", "data/a file.txt"})
}

func TestReportCoverageByVersion(t *testing.T) {
	const fetch = "https://example.org/file - data/partial\n"
	for _, version := range []string{"0.97", "1.0"} {
		files := damagedBag()
		files["bagit.txt"].Data = []byte(strings.Replace(declaration, "1.0", version, 1))
		files["fetch.txt"].Data = []byte(fetch + fetch + "https://example.org/missing - data/absent\n")
		delete(files, "tagmanifest-sha256.txt")
		bag, err := bagit.Open(files)
		assert.NilError(t, err)
		for _, quick := range []bool{false, true} {
			report, err := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{CompletenessOnly: quick})
			assert.NilError(t, err)
			if version == "0.97" {
				assert.DeepEqual(t, report.Missing.Examples, []string{"data/missing"})
				assert.DeepEqual(t, report.Unexpected.Examples, []string{"data/extra"})
				assert.Equal(t, report.MissingEntries.Count, 0)
			} else {
				assert.DeepEqual(t, report.Missing.Examples, []string{"data/absent", "data/missing"})
				assert.DeepEqual(t, report.Unexpected.Examples, []string{"data/extra", "data/partial"})
				assert.DeepEqual(t, report.MissingEntries.Examples, []bagit.ManifestGap{
					{Manifest: "manifest-sha256.txt", Path: "data/absent"},
					{Manifest: "manifest-sha256.txt", Path: "data/extra"},
					{Manifest: "manifest-sha512.txt", Path: "data/absent"},
					{Manifest: "manifest-sha512.txt", Path: "data/extra"},
					{Manifest: "manifest-sha512.txt", Path: "data/partial"},
				})
			}
		}
	}
}

func TestReportErrors(t *testing.T) {
	files := exampleBag()
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	result, err := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{MaxExamples: -1})
	assert.ErrorIs(t, err, fs.ErrInvalid)
	assert.Assert(t, result == nil)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	result, err = bag.VerifyWithReport(ctx, bagit.ReportOptions{})
	assert.ErrorIs(t, err, context.Canceled)
	assert.Assert(t, !result.OK())
	files["manifest-sha256.txt"].Data = []byte("malformed\n")
	result, err = bag.VerifyWithReport(t.Context(), bagit.ReportOptions{})
	assert.ErrorIs(t, err, bagit.ErrInvalidBag)
	assert.Assert(t, result == nil)

	// A file known to exist that fails during Read is an I/O failure.
	bag, err = bagit.OpenWithOptions(unreadableTagFS{MapFS: damagedBag(), name: "data/changed"}, bagit.OpenOptions{VerificationWorkers: 4})
	assert.NilError(t, err)
	result, err = bag.VerifyWithReport(t.Context(), bagit.ReportOptions{})
	assert.ErrorIs(t, err, fs.ErrNotExist)
	assert.Assert(t, !errors.Is(err, bagit.ErrInvalidBag))
	assert.Assert(t, result == nil)
}

func TestConcurrentReports(t *testing.T) {
	files := benchmarkFiles(100, 16, 2)
	for name, file := range files {
		if strings.HasPrefix(name, "data/") {
			file.Data = []byte("wrong")
		}
	}
	bag, err := bagit.OpenWithOptions(files, bagit.OpenOptions{VerificationWorkers: 4})
	assert.NilError(t, err)
	full, err := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{})
	assert.NilError(t, err)
	assert.Equal(t, full.Mismatches.Count, 200)
	examples := slices.Clone(full.Mismatches.Examples[:10])
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			report, err := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{MaxExamples: 10})
			if err != nil || report.Mismatches.Count != 200 || !slices.Equal(report.Mismatches.Examples, examples) {
				t.Errorf("inconsistent report: %v, %v", report, err)
			}
			if !errors.Is(bag.Verify(t.Context()), bagit.ErrInvalidBag) {
				t.Error("expected a checksum error")
			}
			if err := bag.CheckCompleteness(t.Context()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

func TestArchivematicaFixityReport(t *testing.T) {
	dir := os.Getenv("BAGIT_ARCHIVEMATICA_AIP")
	if dir == "" {
		t.Skip("set BAGIT_ARCHIVEMATICA_AIP to the Storage Service fixture")
	}
	source, err := bagit.Open(os.DirFS(dir))
	assert.NilError(t, err)
	work := filepath.Join(t.TempDir(), "working")
	assert.NilError(t, source.Extract(t.Context(), work))
	root, err := os.OpenRoot(work)
	assert.NilError(t, err)
	t.Cleanup(func() { assert.NilError(t, root.Close()) })
	bag, err := bagit.Open(root.FS())
	assert.NilError(t, err)
	report, err := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{})
	assert.NilError(t, err)
	assert.Assert(t, report.OK())

	const changed = "data/objects/hello.txt"
	original, err := root.ReadFile(changed)
	assert.NilError(t, err)
	assert.NilError(t, root.WriteFile(changed, []byte("changed"), 0o600))
	assert.NilError(t, root.Remove("data/README.html"))
	assert.NilError(t, root.WriteFile("data/new", nil, 0o600))
	report, err = bag.VerifyWithReport(t.Context(), bagit.ReportOptions{})
	assert.NilError(t, err)
	assert.Assert(t, !report.OK())
	assert.Assert(t, report.Oxum != nil)
	assert.DeepEqual(t, report.Missing.Examples, []string{"data/README.html"})
	assert.DeepEqual(t, report.Unexpected.Examples, []string{"data/new"})
	assert.DeepEqual(t, report.Mismatches.Examples, []bagit.ChecksumError{{
		Manifest: "manifest-sha256.txt", Algorithm: "sha256", Path: changed,
		Expected: fmt.Sprintf("%x", sha256.Sum256(original)),
		Actual:   fmt.Sprintf("%x", sha256.Sum256([]byte("changed"))),
	}})
}
