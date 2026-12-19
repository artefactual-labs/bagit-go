package bagit_test

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing/fstest"
	"time"

	"go.artefactual.dev/bagit"
)

// Create a bag and verify it as a recipient would.
func Example() {
	ctx := context.Background()
	work, err := os.MkdirTemp("", "deposit-*")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(work) }()

	payload := fstest.MapFS{
		"letter.txt": {Data: []byte("Dear reader,\n")},
	}
	dir := filepath.Join(work, "bag")
	if err := bagit.Create(ctx, payload, dir, bagit.CreateOptions{}); err != nil {
		panic(err)
	}

	// The recipient starts here with the directory containing bagit.txt.
	root, err := os.OpenRoot(dir)
	if err != nil {
		panic(err)
	}
	defer func() { _ = root.Close() }()

	bag, err := bagit.Open(root.FS())
	if err != nil {
		panic(err)
	}
	if err := bag.Verify(ctx); err != nil {
		panic(err)
	}
	fmt.Println("Bag verified")
	// Output: Bag verified
}

// Apply the recipient's limits to a bag in a private, stable directory.
func ExampleOpenDirectory_untrusted() {
	work, err := os.MkdirTemp("", "intake-*")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(work) }()

	// Simulate a deposit with more metadata than the recipient accepts.
	dir := filepath.Join(work, "bag")
	payload := fstest.MapFS{"letter.txt": {Data: []byte("Dear reader,\n")}}
	err = bagit.Create(context.Background(), payload, dir, bagit.CreateOptions{
		Metadata: []bagit.MetadataField{{Label: "Note", Value: strings.Repeat("x", 1024)}},
	})
	if err != nil {
		panic(err)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		panic(err)
	}
	defer func() { _ = root.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	bag, err := bagit.OpenDirectory(root, bagit.DirectoryOptions{
		MaxTagFileBytes:     1 << 10, // Per standard text tag file.
		VerificationWorkers: 2,
	})
	if err == nil {
		err = bag.Verify(ctx)
	}
	switch {
	case errors.Is(err, bagit.ErrTagFileTooLarge):
		fmt.Println("Rejected oversized tag file")
	case err != nil:
		fmt.Println("Could not verify deposit")
	default:
		fmt.Println("Bag verified")
	}
	// Output: Rejected oversized tag file
}

// This producer splits the payload across manifests and leaves percent
// signs unescaped. Select those conventions independently of the read limits.
func ExampleOpenWithOptions() {
	files := fstest.MapFS{
		"bagit.txt":           {Data: []byte("BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n")},
		"manifest-sha256.txt": {Data: fmt.Appendf(nil, "%x data/100%%.txt\n", sha256.Sum256(nil))},
		"manifest-sha512.txt": {Data: fmt.Appendf(nil, "%x data/notes.txt\n", sha512.Sum512(nil))},
		"data/100%.txt":       {},
		"data/notes.txt":      {},
	}
	bag, err := bagit.OpenWithOptions(files, bagit.OpenOptions{
		PayloadCoverage:     bagit.PayloadCoverageCombined,
		PathEscaping:        bagit.PathEscapingLineBreaksOnly,
		VerificationWorkers: 2,
		MaxTagFileBytes:     1 << 20,
	})
	if err != nil {
		panic(err)
	}
	if err := bag.Verify(context.Background()); err != nil {
		panic(err)
	}
	fmt.Println("Bag verified")
	// Output: Bag verified
}

// The application supplies its own HTTP client and decides which URLs to trust.
// This example keeps a small, private working copy in memory.
func ExampleBag_FetchEntries() {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello")
	}))
	defer server.Close()
	client := server.Client()
	client.Timeout = 10 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	files := fstest.MapFS{
		"bagit.txt": {Data: []byte("BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n")},
		"fetch.txt": {Data: fmt.Appendf(nil, "%s/local 4 data/local.txt\n%s/letter 5 data/letter.txt\n", server.URL, server.URL)},
		"manifest-sha256.txt": {Data: fmt.Appendf(nil, "%x data/local.txt\n%x data/letter.txt\n",
			sha256.Sum256([]byte("kept")), sha256.Sum256([]byte("hello")))},
		"data/local.txt": {Data: []byte("kept")},
	}
	ctx := context.Background()
	bag, err := bagit.Open(files)
	if err != nil {
		panic(err)
	}
	entries, err := bag.FetchEntries(ctx)
	if err != nil {
		panic(err)
	}
	for _, entry := range entries {
		if !entry.Outstanding {
			continue
		}
		// Only this URL and destination are expected in this deposit.
		if entry.URI != server.URL+"/letter" || entry.Path != "data/letter.txt" || files[entry.Path] != nil {
			panic("unexpected fetch entry")
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, entry.URI, nil)
		if err != nil {
			panic(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			panic(err)
		}
		const limit = 1 << 20
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		if err := errors.Join(err, resp.Body.Close()); err != nil {
			panic(err)
		}
		if resp.StatusCode != http.StatusOK || len(data) > limit {
			panic("unexpected response")
		}
		files[entry.Path] = &fstest.MapFile{Data: data}
		fmt.Println("Fetched", entry.Path)
	}

	// Reopen the working copy after changing it and check all the checksums.
	completed, err := bagit.Open(files)
	if err != nil {
		panic(err)
	}
	if err := completed.Verify(ctx); err != nil {
		panic(err)
	}
	fmt.Println("Bag verified")
	// Output:
	// Fetched data/letter.txt
	// Bag verified
}

// A completed verification can report several problems in the same bag.
func ExampleBag_VerifyWithReport() {
	digest := sha256.Sum256(nil)
	manifest := fmt.Sprintf("%x data/missing.txt\n%x data/changed.txt\n", digest, digest)
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt":           {Data: []byte("BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n")},
		"manifest-sha256.txt": {Data: []byte(manifest)},
		"data/changed.txt":    {Data: []byte("new contents")},
		"data/other.txt":      {},
	})
	if err != nil {
		panic(err)
	}
	report, err := bag.VerifyWithReport(context.Background(), bagit.ReportOptions{MaxExamples: 10})
	if err != nil {
		panic(err)
	}
	if !report.OK() {
		fmt.Println("Missing", report.Missing.Count, report.Missing.Examples)
		fmt.Println("Unexpected", report.Unexpected.Count, report.Unexpected.Examples)
		for _, issue := range report.Mismatches.Examples {
			fmt.Println("Checksum mismatch", issue.Algorithm, issue.Path)
		}
	}
	// Output:
	// Missing 1 [data/missing.txt]
	// Unexpected 1 [data/other.txt]
	// Checksum mismatch sha256 data/changed.txt
}
