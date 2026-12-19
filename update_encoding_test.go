package bagit_test

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/unicode"
	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
)

func TestUpdatePreservesTagEncoding(t *testing.T) {
	for _, tc := range []struct {
		name  string
		codec encoding.Encoding
		value string
	}{
		{"US-ASCII", encoding.Nop, "Andre"},
		{"ISO-8859-1", charmap.ISO8859_1, "André"},
		{"UTF-16", unicode.UTF16(unicode.LittleEndian, unicode.UseBOM), "安娜 😀"},
		{"UTF-16LE", unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM), "安娜 😀"},
		{"UTF-16BE", unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM), "安娜 😀"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encode := func(text string) []byte {
				t.Helper()
				data, err := tc.codec.NewEncoder().Bytes([]byte(text))
				assert.NilError(t, err)
				return data
			}
			dir := t.TempDir()
			source := fstest.MapFS{
				"bagit.txt":           {Data: fmt.Appendf(nil, "BagIt-Version: 0.97\nTag-File-Character-Encoding: %s\n", tc.name)},
				"bag-info.txt":        {Data: encode("Contact-Name: " + tc.value + "\n")},
				"data/100%.txt":       {Data: []byte("a")},
				"fetch.txt":           {Data: encode("https://example.org/a 1 data/100%.txt\n")},
				"manifest-sha256.txt": {Data: encode(fmt.Sprintf("%x data/100%%.txt\n", sha256.Sum256([]byte("a"))))},
			}
			assert.NilError(t, os.CopyFS(dir, source))
			work := os.DirFS(dir)
			bag, err := bagit.Open(work)
			assert.NilError(t, err)
			assert.NilError(t, bag.Verify(t.Context()))
			baseline, err := bag.SnapshotForUpdate(t.Context())
			assert.NilError(t, err)
			assert.NilError(t, os.WriteFile(filepath.Join(dir, "data", "100%.txt"), []byte("b"), 0o600))
			changes := bagit.Changes{Replaced: []string{"data/100%.txt"}}
			opts := bagit.UpdateOptions{
				Version: "1.0", AddAlgorithms: []string{"sha512"}, AddTagAlgorithms: []string{"sha256"},
				Metadata: []bagit.MetadataField{{Label: "Note", Value: "hello\n" + tc.value}},
			}
			for range 2 {
				assert.NilError(t, baseline.Update(t.Context(), dir, changes, opts))
				assert.NilError(t, bag.Verify(t.Context()))
			}
			decl, err := bag.Declaration()
			assert.NilError(t, err)
			assert.DeepEqual(t, decl, bagit.Declaration{Version: "1.0", Encoding: tc.name})
			fields, err := bag.Metadata(t.Context())
			assert.NilError(t, err)
			assert.DeepEqual(t, fields, []bagit.MetadataField{
				{Label: "Contact-Name", Value: tc.value},
				{Label: "Note", Value: "hello\n" + tc.value},
				{Label: "Payload-Oxum", Value: "1.1"},
			})
			entries, err := bag.FetchEntries(t.Context())
			assert.NilError(t, err)
			assert.DeepEqual(t, entries, []bagit.FetchEntry{{URI: "https://example.org/a", Size: "1", Path: "data/100%.txt"}})
			for _, name := range []string{"bag-info.txt", "manifest-sha256.txt", "manifest-sha512.txt", "tagmanifest-sha256.txt", "fetch.txt"} {
				raw, err := fs.ReadFile(work, name)
				assert.NilError(t, err)
				text, err := tc.codec.NewDecoder().Bytes(raw)
				assert.NilError(t, err)
				if strings.HasPrefix(name, "manifest-") || name == "fetch.txt" {
					assert.Assert(t, strings.Contains(string(text), " data/100%25.txt\n"))
				}
			}
		})
	}
}

func TestUpdateRejectsLossyEncodingBeforeReplacement(t *testing.T) {
	for _, tc := range []struct {
		name, path, tag string
	}{
		{"metadata", "", "bag-info.txt"},
		{"payload", "data/中文.txt", "manifest-sha256.txt"},
		{"tag", "中文.txt", "tagmanifest-sha256.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			source := fstest.MapFS{
				"bagit.txt":           {Data: []byte(strings.Replace(declaration, "UTF-8", "ASCII", 1))},
				"manifest-sha256.txt": {Data: fmt.Appendf(nil, "%x data/a\n", sha256.Sum256(nil))},
				"data/a":              {},
			}
			assert.NilError(t, os.CopyFS(dir, source))
			bag, err := bagit.Open(os.DirFS(dir))
			assert.NilError(t, err)
			baseline, err := bag.SnapshotForUpdate(t.Context())
			assert.NilError(t, err)
			changes := bagit.Changes{}
			opts := bagit.UpdateOptions{AddTagAlgorithms: []string{"sha256"}}
			if tc.path == "" {
				opts.Metadata = []bagit.MetadataField{{Label: "Note", Value: "中文"}}
			} else {
				assert.NilError(t, os.WriteFile(filepath.Join(dir, tc.path), nil, 0o600))
				changes.Added = []string{tc.path}
			}
			err = baseline.Update(t.Context(), dir, changes, opts)
			assert.ErrorIs(t, err, bagit.ErrInvalidBag)
			assert.ErrorContains(t, err, tc.tag)
			_, err = os.Stat(filepath.Join(dir, "bag-info.txt"))
			assert.ErrorIs(t, err, fs.ErrNotExist)
			for name, file := range source {
				data, err := fs.ReadFile(os.DirFS(dir), name)
				assert.NilError(t, err)
				assert.Equal(t, string(data), string(file.Data))
			}
		})
	}
}
