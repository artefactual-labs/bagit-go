package bagit_test

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"testing/iotest"

	"golang.org/x/text/encoding/unicode"
	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
)

func TestInspectEncodedMetadata(t *testing.T) {
	const latin1 = "Contact-Name: Andr\xe9\nContact-Name: Fran\xe7ois\nPayload-Oxum: 5.1\n"
	const utf16 = "Contact-Name: 安娜\nContact-Name: François\nPayload-Oxum: 5.1\n"

	for _, tc := range []struct {
		encoding string
		text     string
		first    string
	}{
		{encoding: "ISO-8859-1", text: latin1, first: "André"},
		{encoding: "UTF-16", text: utf16, first: "安娜"},
	} {
		t.Run(tc.encoding, func(t *testing.T) {
			files := exampleBag()
			files["bagit.txt"].Data = fmt.Appendf(nil, "BagIt-Version: 0.97\nTag-File-Character-Encoding: %s\n", tc.encoding)
			files["bag-info.txt"].Data = []byte(tc.text)
			if tc.encoding == "UTF-16" {
				encoder := unicode.UTF16(unicode.BigEndian, unicode.UseBOM)
				for _, path := range []string{"bag-info.txt", "manifest-sha256.txt", "manifest-sha512.txt"} {
					encoded, err := encoder.NewEncoder().Bytes(files[path].Data)
					assert.NilError(t, err)
					files[path].Data = encoded
				}
			}
			var manifest []byte
			for _, path := range []string{"bagit.txt", "bag-info.txt", "manifest-sha256.txt", "manifest-sha512.txt"} {
				manifest = fmt.Appendf(manifest, "%x %s\n", sha256.Sum256(files[path].Data), path)
			}
			if tc.encoding == "UTF-16" {
				encoded, err := unicode.UTF16(unicode.BigEndian, unicode.UseBOM).NewEncoder().Bytes(manifest)
				assert.NilError(t, err)
				manifest = encoded
			}
			files["tagmanifest-sha256.txt"].Data = manifest
			bag, err := bagit.Open(files)
			assert.NilError(t, err)
			declaration, err := bag.Declaration()
			assert.NilError(t, err)
			assert.DeepEqual(t, declaration, bagit.Declaration{Version: "0.97", Encoding: tc.encoding})
			fields, err := bag.Metadata(t.Context())
			assert.NilError(t, err)
			assert.DeepEqual(t, fields, []bagit.MetadataField{
				{Label: "Contact-Name", Value: tc.first},
				{Label: "Contact-Name", Value: "François"},
				{Label: "Payload-Oxum", Value: "5.1"},
			})
			manifests, err := bag.Manifests(t.Context())
			assert.NilError(t, err)
			assert.Equal(t, len(manifests), 3)
			assert.Equal(t, manifests[0].Entries[0].Path, "data/hello.txt")
			assert.NilError(t, bag.Verify(t.Context()))
		})
	}
}

func TestUTF16MetadataAcrossReadBuffers(t *testing.T) {
	value := strings.Repeat("中文😀", 4097)
	encoded, err := unicode.UTF16(unicode.LittleEndian, unicode.UseBOM).NewEncoder().Bytes([]byte("Note: " + value + "\r\n"))
	assert.NilError(t, err)
	files := fstest.MapFS{
		"bagit.txt":    {Data: []byte(strings.Replace(declaration, "UTF-8", "UTF-16", 1))},
		"bag-info.txt": {Data: encoded},
	}
	for _, source := range []fs.FS{files, shortTagReads{MapFS: files}} {
		bag, err := bagit.Open(source)
		assert.NilError(t, err)
		fields, err := bag.Metadata(t.Context())
		assert.NilError(t, err)
		assert.DeepEqual(t, fields, []bagit.MetadataField{{Label: "Note", Value: value}})
	}
	bag, err := bagit.Open(unreadableTagFS{MapFS: files, name: "bag-info.txt"})
	assert.NilError(t, err)
	_, err = bag.Metadata(t.Context())
	assert.ErrorIs(t, err, fs.ErrNotExist)
	assert.Assert(t, !errors.Is(err, bagit.ErrInvalidBag))
}

func TestInspectIncompleteFetch(t *testing.T) {
	files := exampleBag()
	delete(files, "tagmanifest-sha256.txt")
	delete(files, "bag-info.txt")
	files["fetch.txt"] = &fstest.MapFile{Data: []byte("https://example.com/other 10 data/other.txt\n")}
	contents := []byte("ten bytes!")
	files["manifest-sha256.txt"].Data = fmt.Appendf(files["manifest-sha256.txt"].Data, "%x data/other.txt\n", sha256.Sum256(contents))
	files["manifest-sha512.txt"].Data = fmt.Appendf(files["manifest-sha512.txt"].Data, "%x data/other.txt\n", sha512.Sum512(contents))
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	entries, err := bag.FetchEntries(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, entries, []bagit.FetchEntry{
		{URI: "https://example.com/other", Size: "10", Path: "data/other.txt", Outstanding: true},
	})
	assert.ErrorIs(t, bag.CheckCompleteness(t.Context()), bagit.ErrInvalidBag)
	assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrInvalidBag)
	files["data/other.txt"] = &fstest.MapFile{Data: contents}
	assert.NilError(t, bag.Verify(t.Context()))
}

func TestFetchEntriesCancelsDuringPayloadWalk(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	files := exampleBag()
	files["fetch.txt"] = &fstest.MapFile{Data: []byte("https://example.com/hello 5 data/hello.txt\n")}
	source := observedReadDirFS{FS: files, readDir: func(name string) ([]fs.DirEntry, error) {
		entries, err := fs.ReadDir(files, name)
		if name == "data" {
			cancel()
		}
		return entries, err
	}}
	bag, err := bagit.Open(source)
	assert.NilError(t, err)
	_, err = bag.FetchEntries(ctx)
	assert.ErrorIs(t, err, context.Canceled)
}

type observedReadDirFS struct {
	fs.FS
	readDir func(string) ([]fs.DirEntry, error)
}

func (s observedReadDirFS) ReadDir(name string) ([]fs.DirEntry, error) {
	return s.readDir(name)
}

func TestUnreadableTagDirectory(t *testing.T) {
	const dir = "me\u0301tadata"
	files := exampleBag()
	files[dir+"/file"] = &fstest.MapFile{}
	source := observedReadDirFS{FS: files, readDir: func(name string) ([]fs.DirEntry, error) {
		if name == dir {
			return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrPermission}
		}
		return fs.ReadDir(files, name)
	}}
	bag, err := bagit.Open(source)
	assert.NilError(t, err)
	// Unlisted tags may be ignored for verification. A complete inventory,
	// extraction, or snapshot must surface the directory error.
	assert.NilError(t, bag.Verify(t.Context()))
	_, err = bag.TagFiles(t.Context())
	assert.ErrorIs(t, err, fs.ErrPermission)
	_, err = bag.PathConflicts(t.Context())
	assert.ErrorIs(t, err, fs.ErrPermission)
	_, err = bag.SnapshotForUpdate(t.Context())
	assert.ErrorIs(t, err, fs.ErrPermission)
	parent := t.TempDir()
	dst := filepath.Join(parent, "copy")
	assert.ErrorIs(t, bag.Extract(t.Context(), dst), fs.ErrPermission)
	assert.ErrorIs(t, bagit.Create(t.Context(), source, dst, bagit.CreateOptions{}), fs.ErrPermission)
	assertPaths(t, os.DirFS(parent))
	for _, name := range []string{dir, "métadata"} {
		files["tagmanifest-sha256.txt"].Data = fmt.Appendf(nil, "%x %s/file\n", sha256.Sum256(nil), name)
		report, err := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{})
		assert.ErrorIs(t, err, fs.ErrPermission)
		assert.Assert(t, report == nil)
		assert.Assert(t, !errors.Is(err, bagit.ErrInvalidBag))
	}
}

func TestInspectionPropagatesCancellation(t *testing.T) {
	for _, operation := range []string{"tags", "conflicts", "manifests"} {
		t.Run(operation, func(t *testing.T) {
			files := exampleBag()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			reads := &observedFS{FS: files, read: func(name string) {
				if operation == "manifests" && name == "manifest-sha256.txt" {
					cancel()
				}
			}}
			source := observedReadDirFS{FS: reads, readDir: func(name string) ([]fs.DirEntry, error) {
				if name == "metadata" {
					cancel()
				}
				return fs.ReadDir(files, name)
			}}
			files["metadata/file"] = &fstest.MapFile{}
			bag, err := bagit.Open(source)
			assert.NilError(t, err)
			switch operation {
			case "tags":
				_, err = bag.TagFiles(ctx)
			case "conflicts":
				_, err = bag.PathConflicts(ctx)
			case "manifests":
				_, err = bag.Manifests(ctx)
			}
			assert.ErrorIs(t, err, context.Canceled)
		})
	}
}

func TestTypedReaderErrors(t *testing.T) {
	files := exampleBag()
	files["bagit.txt"].Data = []byte(strings.Replace(declaration, "UTF-8", "X-Unknown", 1))
	_, err := bagit.Open(files)
	assert.ErrorIs(t, err, bagit.ErrUnsupportedEncoding)
	var issue *bagit.BagError
	assert.Assert(t, errors.As(err, &issue))
	assert.Equal(t, issue.Path, "bagit.txt")
	assert.Equal(t, issue.Line, 2)

	files["bagit.txt"].Data = []byte(strings.Replace(declaration, "UTF-8", "UTF-16", 1))
	files["bag-info.txt"].Data = []byte{0xfe, 0xff, 0xd8, 0x00, 0x00, 0x41}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	_, err = bag.Metadata(t.Context())
	assert.ErrorIs(t, err, bagit.ErrInvalidBag)
	assert.Assert(t, errors.As(err, &issue))
	assert.Equal(t, issue.Path, "bag-info.txt")

	files["bagit.txt"].Data = []byte(declaration)
	delete(files, "bag-info.txt")
	files["manifest-unknown.txt"] = &fstest.MapFile{}
	assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrUnsupportedAlgorithm)
	delete(files, "manifest-unknown.txt")
	files["data/bad\xff"] = &fstest.MapFile{}
	assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrInvalidSourcePath)
}

func TestVerifyReportsUnreadableOptionalTagFiles(t *testing.T) {
	for _, name := range []string{"bag-info.txt", "fetch.txt"} {
		t.Run(name, func(t *testing.T) {
			files := exampleBag()
			delete(files, "tagmanifest-sha256.txt")
			files["fetch.txt"] = &fstest.MapFile{Data: []byte("https://example.com/hello 5 data/hello.txt\n")}
			bag, err := bagit.Open(unreadableTagFS{MapFS: files, name: name})
			assert.NilError(t, err)
			err = bag.Verify(t.Context())
			assert.ErrorIs(t, err, fs.ErrNotExist)
			assert.Assert(t, !errors.Is(err, bagit.ErrInvalidBag))

			delete(files, name)
			assert.NilError(t, bag.Verify(t.Context()))
		})
	}
}

type unreadableTagFS struct {
	fstest.MapFS
	name string
}

// A successful directory listing need not imply read access to a file.
type deniedOpenFS struct {
	fs.FS
	name string
}

func (s deniedOpenFS) Open(name string) (fs.File, error) {
	if name == s.name {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrPermission}
	}
	return s.FS.Open(name)
}

func TestListedFilesWithoutReadAccess(t *testing.T) {
	for _, name := range []string{"manifest-sha256.txt", "data/hello.txt"} {
		t.Run(name, func(t *testing.T) {
			bag, err := bagit.Open(deniedOpenFS{FS: exampleBag(), name: name})
			assert.NilError(t, err)
			if name == "data/hello.txt" {
				assert.NilError(t, bag.CheckCompleteness(t.Context()))
			} else {
				assert.ErrorIs(t, bag.CheckCompleteness(t.Context()), fs.ErrPermission)
			}
			report, err := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{})
			assert.Assert(t, report == nil)
			assert.ErrorIs(t, err, fs.ErrPermission)
			assert.ErrorContains(t, err, name)
			assert.Assert(t, !errors.Is(err, bagit.ErrInvalidBag))
			parent := t.TempDir()
			assert.ErrorIs(t, bag.ExtractPayload(t.Context(), filepath.Join(parent, "copy")), fs.ErrPermission)
			assertPaths(t, os.DirFS(parent))
		})
	}
}

func (s unreadableTagFS) Open(name string) (fs.File, error) {
	file, err := s.MapFS.Open(name)
	if err != nil || name != s.name {
		return file, err
	}
	return unreadableTag{File: file, name: name}, nil
}

type unreadableTag struct {
	fs.File
	name string
}

func (f unreadableTag) Read([]byte) (int, error) {
	return 0, &fs.PathError{Op: "read", Path: f.name, Err: fs.ErrNotExist}
}

func TestVerifyReportsReadErrorAfterCR(t *testing.T) {
	const manifest = "manifest-sha256.txt"
	files := exampleBag()
	delete(files, "tagmanifest-sha256.txt")
	files[manifest].Data = fmt.Appendf(nil, "%x data/hello.txt\r", sha256.Sum256([]byte("hello")))
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))

	bag, err = bagit.Open(manifestReadErrorFS{FS: files, manifest: manifest})
	assert.NilError(t, err)
	assert.ErrorIs(t, bag.Verify(t.Context()), iotest.ErrTimeout)
}

type manifestReadErrorFS struct {
	fs.FS
	manifest string
}

func (s manifestReadErrorFS) Open(name string) (fs.File, error) {
	file, err := s.FS.Open(name)
	if err != nil || name != s.manifest {
		return file, err
	}
	reader := iotest.DataErrReader(iotest.TimeoutReader(file))
	return fileWithReader{File: file, reader: reader}, nil
}

type fileWithReader struct {
	fs.File
	reader io.Reader
}

func (f fileWithReader) Read(p []byte) (int, error) { return f.reader.Read(p) }

func TestCheckCompletenessCancelsDuringTagResolution(t *testing.T) {
	files := exampleBag()
	files["x/a.txt"] = &fstest.MapFile{}
	files["y/a.txt"] = &fstest.MapFile{}
	manifest := files["tagmanifest-sha256.txt"]
	digest := sha256.Sum256(nil)
	manifest.Data = fmt.Appendf(manifest.Data, "%x x/a.txt\n%x y/a.txt\n", digest, digest)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	source := observedReadDirFS{FS: files, readDir: func(name string) ([]fs.DirEntry, error) {
		entries, err := fs.ReadDir(files, name)
		if name == "x" {
			cancel()
		}
		if name == "y" {
			t.Error("listed y after cancellation")
		}
		return entries, err
	}}
	bag, err := bagit.Open(source)
	assert.NilError(t, err)
	assert.ErrorIs(t, bag.CheckCompleteness(ctx), context.Canceled)
}

func TestVerifyNormalizesFullTagPath(t *testing.T) {
	const requested = "café/résumé.txt"
	const normalized = "cafe\u0301/re\u0301sume\u0301.txt"
	files := exampleBag()
	files["café/first.txt"] = &fstest.MapFile{}
	files["cafe\u0301/entre\u0301e.txt"] = &fstest.MapFile{}
	files[normalized] = &fstest.MapFile{}
	manifest := files["tagmanifest-sha256.txt"]
	digest := sha256.Sum256(nil)
	manifest.Data = fmt.Appendf(manifest.Data, "%x café/entrée.txt\n%x %s\n", digest, digest, requested)
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))

	files["café/re\u0301sume\u0301.txt"] = &fstest.MapFile{Data: []byte("other file")}
	assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrAmbiguousPath)
	files[requested] = &fstest.MapFile{}
	files[normalized].Data = []byte("other file")
	assert.NilError(t, bag.Verify(t.Context()))
}

func TestVerifyManifestDigestAndLineEndings(t *testing.T) {
	const manifest = "manifest-sha256.txt"
	digest := fmt.Sprintf("%X", sha256.Sum256(nil))
	files := fstest.MapFS{
		"bagit.txt":  {Data: []byte(declaration)},
		"data/a.txt": {},
		"data/b.txt": {},
		"data/c.txt": {},
		"data/d.txt": {},
		manifest: {Data: fmt.Appendf(nil, "%s data/a.txt\r\n%s data/b.txt\r%s data/c.txt\n%s data/d.txt",
			digest, digest, digest, digest)},
	}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))

	for _, invalid := range []string{digest[:len(digest)-2], digest + "00", "ZZ" + digest[2:]} {
		files[manifest].Data = fmt.Appendf(nil, "%s data/a.txt\n%s data/b.txt\n", digest, invalid)
		err := bag.Verify(t.Context())
		var detail *bagit.BagError
		assert.ErrorIs(t, err, bagit.ErrInvalidBag)
		assert.Assert(t, errors.As(err, &detail))
		assert.Equal(t, detail.Path, manifest)
		assert.Equal(t, detail.Line, 2)
	}
}

func FuzzVerifyManifest(f *testing.F) {
	const manifest = "manifest-sha256.txt"
	const payload = "hello"
	const name = "data/hello.txt"
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
	f.Add(fmt.Appendf(nil, "%s  %s\n", digest, name))
	f.Add(fmt.Appendf(nil, "%s\t%s\r\n", strings.ToUpper(digest), name))
	f.Add(fmt.Appendf(nil, "%s  data/hello%%0D.txt", digest))
	f.Add([]byte("not-a-checksum\xff\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			t.Skip()
		}
		bag, err := bagit.Open(fstest.MapFS{
			"bagit.txt": {Data: []byte(declaration)},
			manifest:    {Data: data},
			name:        {Data: []byte(payload)},
		})
		assert.NilError(t, err)
		verdict := bag.Verify(t.Context())
		report, err := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{MaxExamples: 1})
		if err != nil {
			assert.ErrorIs(t, err, bagit.ErrInvalidBag)
			assert.Assert(t, report == nil)
		}
		assert.Equal(t, report.OK(), verdict == nil)
		if verdict != nil {
			assert.ErrorIs(t, verdict, bagit.ErrInvalidBag)
			return
		}
		manifests, err := bag.Manifests(t.Context())
		assert.NilError(t, err)
		assert.DeepEqual(t, manifests, []bagit.Manifest{{
			Name: manifest, Algorithm: "sha256", Entries: []bagit.ManifestEntry{{Path: name, Digest: digest}},
		}})
	})
}

func TestLongManifestEntry(t *testing.T) {
	path := "data/" + strings.Repeat("f", 100_000)
	files := fstest.MapFS{
		"bagit.txt":           {Data: []byte(declaration)},
		"manifest-sha256.txt": {Data: fmt.Appendf(nil, "%x %s\n", sha256.Sum256(nil), path)},
		path:                  {},
	}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
}

func TestNormalizedPayloadPaths(t *testing.T) {
	const composed = "data/资料/ǻ.txt"
	const decomposed = "data/资料/a\u030a\u0301.txt"
	const partial = "data/资料/å\u0301.txt"
	files := fstest.MapFS{
		"bagit.txt":           {Data: []byte(declaration)},
		"manifest-sha256.txt": {Data: fmt.Appendf(nil, "%x %s\n", sha256.Sum256(nil), composed)},
		decomposed:            {},
	}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))

	files[partial] = &fstest.MapFile{}
	assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrAmbiguousPath)
	files["fetch.txt"] = &fstest.MapFile{Data: []byte("https://example.org/file - " + composed + "\n")}
	_, err = bag.FetchEntries(t.Context())
	assert.ErrorIs(t, err, bagit.ErrAmbiguousPath)
	err = bag.CheckCompleteness(t.Context())
	assert.ErrorIs(t, err, bagit.ErrAmbiguousPath)
	assert.ErrorContains(t, err, "fetch.txt:1")
	delete(files, "fetch.txt")

	// Two distinct names can still be checked when both are listed exactly.
	files["manifest-sha256.txt"].Data = fmt.Appendf(nil, "%x %s\n%x %s\n", sha256.Sum256(nil), decomposed, sha256.Sum256(nil), partial)
	assert.NilError(t, bag.Verify(t.Context()))
}

func TestInspectionErrors(t *testing.T) {
	_, err := bagit.Open(nil)
	assert.ErrorIs(t, err, fs.ErrInvalid)
	files := exampleBag()
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = bag.TagFiles(cancelled)
	assert.ErrorIs(t, err, context.Canceled)
	// A Bag is a view. An earlier successful Open cannot make a later
	// operation trust a declaration that no longer exists.
	delete(files, "bagit.txt")
	for _, tc := range []struct {
		name string
		ctx  context.Context
		want error
	}{
		{"cancelled", cancelled, context.Canceled},
		{"missing declaration", t.Context(), fs.ErrNotExist},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := bag.Metadata(tc.ctx)
			assert.ErrorIs(t, err, tc.want)
			_, err = bag.Manifests(tc.ctx)
			assert.ErrorIs(t, err, tc.want)
			_, err = bag.FetchEntries(tc.ctx)
			assert.ErrorIs(t, err, tc.want)
			_, err = bag.PayloadOxum(tc.ctx)
			assert.ErrorIs(t, err, tc.want)
			assert.ErrorIs(t, bag.CheckPayloadOxum(tc.ctx), tc.want)
			_, err = bag.SnapshotForUpdate(tc.ctx)
			assert.ErrorIs(t, err, tc.want)
		})
	}
	files["bagit.txt"] = &fstest.MapFile{Mode: fs.ModeSymlink}
	_, err = bagit.Open(files)
	assert.ErrorIs(t, err, bagit.ErrInvalidBag)
	files["bagit.txt"] = &fstest.MapFile{Data: []byte(declaration)}
	files["fetch.txt"] = &fstest.MapFile{Data: []byte("https://example.org/p - data/hello.txt\n")}
	delete(files, "data/hello.txt")
	assert.ErrorIs(t, bag.CheckPayloadOxum(t.Context()), fs.ErrNotExist)
	files["data"] = &fstest.MapFile{}
	_, err = bag.FetchEntries(t.Context())
	assert.ErrorIs(t, err, bagit.ErrInvalidBag)
	files["tag/bad\xff"] = &fstest.MapFile{}
	_, err = bag.TagFiles(t.Context())
	assert.ErrorIs(t, err, bagit.ErrInvalidSourcePath)
	_, err = bag.PathConflicts(t.Context())
	assert.ErrorIs(t, err, bagit.ErrInvalidSourcePath)
}

func TestTagManifestRejectsNonTagReferences(t *testing.T) {
	for _, name := range []string{"data/hello.txt", "tagmanifest-sha256.txt", "directory", "bag-info.txt/not-a-file", "link"} {
		t.Run(name, func(t *testing.T) {
			files := exampleBag()
			files["directory"] = &fstest.MapFile{Mode: fs.ModeDir}
			files["link"] = &fstest.MapFile{Mode: fs.ModeSymlink}
			files["tagmanifest-sha256.txt"].Data = fmt.Appendf(nil, "%x %s\n", sha256.Sum256(nil), name)
			bag, err := bagit.Open(files)
			assert.NilError(t, err)
			err = bag.Verify(t.Context())
			assert.ErrorIs(t, err, bagit.ErrInvalidBag)
			assert.ErrorContains(t, err, name)
		})
	}
}

type closeErrorFS struct {
	fs.FS
	name string
}

func (s closeErrorFS) Open(name string) (fs.File, error) {
	f, err := s.FS.Open(name)
	if err != nil || name != s.name {
		return f, err
	}
	return closeErrorFile{f}, nil
}

type closeErrorFile struct{ fs.File }

func (f closeErrorFile) Close() error {
	return errors.Join(f.File.Close(), iotest.ErrTimeout)
}

func TestVerificationRejectsCloseErrors(t *testing.T) {
	for _, name := range []string{"bagit.txt", "bag-info.txt", "manifest-sha256.txt", "data/hello.txt"} {
		t.Run(name, func(t *testing.T) {
			bag, err := bagit.Open(closeErrorFS{FS: exampleBag(), name: name})
			if err == nil {
				report, reportErr := bag.VerifyWithReport(t.Context(), bagit.ReportOptions{})
				assert.ErrorIs(t, reportErr, iotest.ErrTimeout)
				assert.Assert(t, report == nil)
				err = bag.Verify(t.Context())
			}
			assert.ErrorIs(t, err, iotest.ErrTimeout)
			assert.ErrorContains(t, err, name)
			assert.Assert(t, !errors.Is(err, bagit.ErrInvalidBag))
		})
	}
}

func TestCheckPayloadOxum(t *testing.T) {
	files := exampleBag()
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	oxum, err := bag.PayloadOxum(t.Context())
	assert.NilError(t, err)
	assert.DeepEqual(t, oxum, &bagit.PayloadOxum{Bytes: 5, Files: 1})
	assert.NilError(t, bag.CheckPayloadOxum(t.Context()))
	files["data/hello.txt"].Data = []byte("HELLO")
	assert.NilError(t, bag.CheckPayloadOxum(t.Context()))
	assert.ErrorIs(t, bag.Verify(t.Context()), bagit.ErrInvalidBag)
	delete(files, "bag-info.txt")
	assert.ErrorIs(t, bag.CheckPayloadOxum(t.Context()), bagit.ErrMissingOxum)
}

func TestLegacySplitManifests(t *testing.T) {
	files := exampleBag()
	files["bagit.txt"].Data = []byte(strings.Replace(declaration, "1.0", "0.97", 1))
	delete(files, "tagmanifest-sha256.txt")
	delete(files, "bag-info.txt")
	files["data/second.txt"] = &fstest.MapFile{Data: []byte("second")}
	files["manifest-sha512.txt"].Data = fmt.Appendf(files["manifest-sha512.txt"].Data[:0], "%s data/second.txt\n", strings.Repeat("0", 128))
	t.Run("version default", func(t *testing.T) {
		bag, err := bagit.Open(files)
		assert.NilError(t, err)
		assert.NilError(t, bag.CheckCompleteness(t.Context()))
		var mismatch *bagit.ChecksumError
		assert.Assert(t, errors.As(bag.Verify(t.Context()), &mismatch))
		assert.Equal(t, mismatch.Path, "data/second.txt")
	})
	t.Run("per-manifest override", func(t *testing.T) {
		bag, err := bagit.OpenWithOptions(files, bagit.OpenOptions{PayloadCoverage: bagit.PayloadCoveragePerManifest})
		assert.NilError(t, err)
		assert.ErrorIs(t, bag.CheckCompleteness(t.Context()), bagit.ErrInvalidBag)
	})
	t.Run("missing from both manifests", func(t *testing.T) {
		files["data/last.txt"] = &fstest.MapFile{}
		files["data/first.txt"] = &fstest.MapFile{}
		bag, err := bagit.Open(files)
		assert.NilError(t, err)
		err = bag.CheckCompleteness(t.Context())
		assert.ErrorIs(t, err, bagit.ErrInvalidBag)
		assert.ErrorContains(t, err, `payload manifests: missing entry for "data/first.txt"`)
	})
}
