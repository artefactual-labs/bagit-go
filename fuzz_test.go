package bagit_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"testing/iotest"
	"unicode/utf8"

	"golang.org/x/text/encoding/unicode"
	"golang.org/x/text/unicode/norm"
	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
)

func FuzzTagFileChunking(f *testing.F) {
	const metadata = "Contact-Name: 安娜\r\n note\rContact-Name: 😀\nPayload-Oxum: 0.1"
	const fetch = "https://example.org/file - data/hello.txt\r\nhttps://example.org/other 12 data/other%0Aname\r"
	const utf16WithBOM = uint8(1)
	encoder := unicode.UTF16(unicode.BigEndian, unicode.UseBOM).NewEncoder()
	encodedMetadata, err := encoder.Bytes([]byte(metadata))
	assert.NilError(f, err)
	encodedFetch, err := encoder.Bytes([]byte(fetch))
	assert.NilError(f, err)
	f.Add(uint8(0), false, []byte(metadata), []byte(fetch))
	f.Add(utf16WithBOM, true, encodedMetadata, encodedFetch)
	f.Add(utf16WithBOM, false, []byte{0xfe, 0xff, 0xd8, 0x00}, []byte{0xff})
	f.Add(uint8(4), true, []byte("Contact-Name: Andr\xe9\r"), []byte(fetch))

	f.Fuzz(func(t *testing.T, charset uint8, legacy bool, metadata, fetch []byte) {
		if len(metadata) > 16<<10 || len(fetch) > 16<<10 {
			t.Skip()
		}
		encodings := [...]string{"UTF-8", "UTF-16", "UTF-16BE", "UTF-16LE", "ISO-8859-1", "US-ASCII"}
		version := "1.0"
		if legacy {
			version = "0.97"
		}
		files := fstest.MapFS{
			"bagit.txt":      {Data: fmt.Appendf(nil, "BagIt-Version: %s\nTag-File-Character-Encoding: %s\n", version, encodings[int(charset)%len(encodings)])},
			"bag-info.txt":   {Data: metadata},
			"fetch.txt":      {Data: fetch},
			"data/hello.txt": {},
		}
		whole, err := bagit.Open(files)
		assert.NilError(t, err)
		chunked, err := bagit.Open(shortTagReads{MapFS: files})
		assert.NilError(t, err)

		wantFields, wantErr := whole.Metadata(t.Context())
		gotFields, gotErr := chunked.Metadata(t.Context())
		assert.Equal(t, fmt.Sprint(gotErr), fmt.Sprint(wantErr))
		assert.DeepEqual(t, gotFields, wantFields)

		wantEntries, wantErr := whole.FetchEntries(t.Context())
		gotEntries, gotErr := chunked.FetchEntries(t.Context())
		assert.Equal(t, fmt.Sprint(gotErr), fmt.Sprint(wantErr))
		assert.DeepEqual(t, gotEntries, wantEntries)
	})
}

type shortTagReads struct{ fstest.MapFS }

func (s shortTagReads) Open(name string) (fs.File, error) {
	file, err := s.MapFS.Open(name)
	if err != nil || name != "bag-info.txt" && name != "fetch.txt" {
		return file, err
	}
	return fileWithReader{File: file, reader: iotest.OneByteReader(file)}, nil
}

func FuzzConvertFetchPath(f *testing.F) {
	f.Add("50%", false)
	f.Add("cafe\u0301\r\nnotes", true)
	f.Add("資料", false)
	f.Add("literal%0a", false)
	f.Add("literal%0D", true)
	f.Add("\U00033a69", true)

	f.Fuzz(func(t *testing.T, part string, fromLegacy bool) {
		if len(part) > 80 || !utf8.ValidString(part) || strings.ContainsAny(part, "/\\\x00") {
			t.Skip()
		}
		if runtime.GOOS == "windows" && (strings.ContainsAny(part, `<>:"|?*`) || strings.ContainsFunc(part, func(r rune) bool { return r < ' ' })) {
			t.Skip()
		}

		const uri = "https://example.org/payload"
		name := "file-" + part + ".txt"
		path := "data/" + name
		originalVersion, targetVersion := "1.0", "0.97"
		if fromLegacy {
			originalVersion, targetVersion = targetVersion, originalVersion
		}
		escaped := path
		if !fromLegacy {
			escaped = strings.ReplaceAll(escaped, "%", "%25")
		}
		escaped = strings.NewReplacer("\r", "%0D", "\n", "%0A").Replace(escaped)
		upper := strings.ToUpper(part)
		legacyCannotRepresent := strings.Contains(upper, "%0A") || strings.Contains(upper, "%0D")

		directory := filepath.Join(t.TempDir(), "bag")
		err := bagit.Create(t.Context(), fstest.MapFS{name: {Data: []byte("payload")}}, directory, bagit.CreateOptions{
			Version:    originalVersion,
			Algorithms: []string{"sha256"},
			TagFiles:   fstest.MapFS{"fetch.txt": {Data: fmt.Appendf(nil, "%s - %s\n", uri, escaped)}},
		})
		if cause, ok := errors.AsType[*fs.PathError](err); ok && filepath.Base(cause.Path) == name {
			// Some volumes reject otherwise valid UTF-8 filenames. Only
			// exclude a case if an independent write fails the same way.
			probe := filepath.Join(filepath.Dir(directory), name)
			if probeErr := os.WriteFile(probe, nil, 0o600); errors.Is(probeErr, cause.Err) {
				t.Skipf("unsupported filename on this filesystem: %v", probeErr)
			}
		}
		if fromLegacy && legacyCannotRepresent {
			assert.ErrorIs(t, err, bagit.ErrInvalidSourcePath)
			return
		}
		assert.NilError(t, err)
		want := bagit.FetchEntry{URI: uri, Path: path}
		original := checkFuzzFetchPath(t, directory, originalVersion, want)
		baseline, err := original.SnapshotForUpdate(t.Context())
		assert.NilError(t, err)
		err = baseline.Update(t.Context(), directory, bagit.Changes{}, bagit.UpdateOptions{Version: targetVersion})
		if legacyCannotRepresent {
			assert.ErrorIs(t, err, bagit.ErrInvalidSourcePath)
			checkFuzzFetchPath(t, directory, originalVersion, want)
			return
		}
		assert.NilError(t, err)
		checkFuzzFetchPath(t, directory, targetVersion, want)
	})
}

func checkFuzzFetchPath(t *testing.T, directory, version string, want bagit.FetchEntry) *bagit.Bag {
	t.Helper()
	bag, err := bagit.Open(os.DirFS(directory))
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	decl, err := bag.Declaration()
	assert.NilError(t, err)
	assert.Equal(t, decl.Version, version)
	entries, err := bag.FetchEntries(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, entries, []bagit.FetchEntry{want})
	manifests, err := bag.Manifests(t.Context())
	assert.NilError(t, err)
	assert.Equal(t, len(manifests), 2)
	assert.Equal(t, len(manifests[0].Entries), 1)
	assert.Equal(t, norm.NFC.String(manifests[0].Entries[0].Path), norm.NFC.String(want.Path))
	return bag
}
