package bagit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"math"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/transform"
)

var lineEndings = strings.NewReplacer("\r\n", "\n", "\r", "\n")

// Declaration contains the values recorded in bagit.txt.
type Declaration struct {
	Version  string
	Encoding string
}

type bagFormat struct {
	Declaration
	encoding        string
	payloadCoverage PayloadManifestCoverage
	pathEscaping    PathEscaping
	maxTagFileBytes int64
}

func (f bagFormat) legacy() bool {
	return f.Version != "1.0"
}

func (f bagFormat) perManifestCoverage() bool {
	return f.payloadCoverage == PayloadCoveragePerManifest ||
		f.payloadCoverage == PayloadCoverageByVersion && !f.legacy()
}

func (f bagFormat) escapesPercent() bool {
	return f.pathEscaping == PathEscapingRFC8493 ||
		f.pathEscaping == PathEscapingByVersion && !f.legacy()
}

type readMode uint8

const (
	readForInspection readMode = iota
	readForVerification
	readForUpdate
)

// A bagReader holds the directory listing and tag data for a single operation.
// Only the format and the captured bytes need to survive in an update baseline.
type bagReader struct {
	bagFormat
	fsys   fs.FS
	root   bagRoot
	parsed *parsedTagChecksums
	raw    map[string][]byte
}

func (b *Bag) reader(ctx context.Context, mode readMode) (bagReader, error) {
	if err := ctx.Err(); err != nil {
		return bagReader{}, err
	}
	fsys, opts := b.fsys, b.opts
	const name = "bagit.txt"
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return bagReader{}, err
	}
	root := bagRoot(entries)
	if root.entry(name) == nil {
		return bagReader{}, problem(name, 0, errors.Join(ErrInvalidBag, fs.ErrNotExist), "missing declaration")
	}
	if err := root.requireRegular(name); err != nil {
		return bagReader{}, err
	}
	data, err := readTagBytes(ctx, fsys, name, opts.MaxTagFileBytes)
	if err != nil {
		return bagReader{}, err
	}
	if !utf8.Valid(data) || bytes.HasPrefix(data, []byte("\ufeff")) {
		return bagReader{}, problem(name, 0, ErrInvalidBag, "expected UTF-8 without a byte order mark")
	}
	lines := strings.Split(strings.TrimSuffix(lineEndings.Replace(string(data)), "\n"), "\n")
	if len(lines) != 2 {
		return bagReader{}, problem(name, 0, ErrInvalidBag, "expected the version and encoding declarations")
	}
	first, version, _ := strings.Cut(lines[0], ":")
	second, encoding, _ := strings.Cut(lines[1], ":")
	version, encoding = strings.TrimSpace(version), strings.TrimSpace(encoding)
	if strings.TrimSpace(first) != "BagIt-Version" || strings.TrimSpace(second) != "Tag-File-Character-Encoding" || encoding == "" {
		return bagReader{}, problem(name, 0, ErrInvalidBag, "expected the version and encoding declarations")
	}
	switch version {
	case "0.93", "0.94", "0.95", "0.96", "0.97", "1.0":
	default:
		return bagReader{}, problem(name, 1, ErrUnsupportedVersion, "unsupported BagIt version %q", version)
	}
	if version == "1.0" && (lines[0] != "BagIt-Version: "+version || lines[1] != "Tag-File-Character-Encoding: "+encoding) {
		return bagReader{}, problem(name, 0, ErrInvalidBag, "expected the version and encoding declarations")
	}
	charset := strings.ToLower(strings.ReplaceAll(encoding, "_", "-"))
	switch charset {
	case "utf8", "utf-8":
		charset = "utf-8"
	case "latin1", "latin-1", "iso8859-1", "iso-8859-1":
		charset = "iso-8859-1"
	case "utf-16", "utf-16be", "utf-16le", "us-ascii", "ascii":
	default:
		return bagReader{}, problem(name, 2, ErrUnsupportedEncoding, "unsupported tag file encoding %q", encoding)
	}
	r := bagReader{
		fsys:            fsys,
		root:            root,
		Version:         version,
		Encoding:        encoding,
		encoding:        charset,
		payloadCoverage: opts.PayloadCoverage,
		pathEscaping:    opts.PathEscaping,
		maxTagFileBytes: opts.MaxTagFileBytes,
	}
	switch mode {
	case readForVerification:
		_, tags := root.manifests()
		r.parsed = &parsedTagChecksums{}
		r.parsed.setAlgorithms(tags)
		for _, writer := range r.parsed.hashers(name) {
			_, _ = writer.Write(data) // hash.Hash.Write never returns an error.
		}
	case readForUpdate:
		r.raw = map[string][]byte{name: data}
	}
	return r, nil
}

// Read the actual byte stream rather than allocating from an untrusted
// size in an archive header. The caller has checked the directory entry.
func readTagBytes(ctx context.Context, fsys fs.FS, name string, limit int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	file, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	if name == "bagit.txt" && limit == 0 {
		limit = 64 << 10
	}
	raw := limitTag(file, name, limit)
	data, err := io.ReadAll(contextReader{ctx: ctx, reader: raw})
	if err := errors.Join(err, file.Close(), ctx.Err()); err != nil {
		return nil, fmt.Errorf("reading %q: %w", name, err)
	}
	return data, nil
}

func limitTag(r io.Reader, name string, limit int64) io.Reader {
	if limit == 0 {
		return r
	}
	return &tagReader{reader: r, name: name, remaining: limit}
}

type tagReader struct {
	reader    io.Reader
	name      string
	remaining int64
}

func (r *tagReader) Read(p []byte) (int, error) {
	// Probe one byte past the limit so a truncated file cannot look complete.
	if int64(len(p)) > r.remaining {
		p = p[:r.remaining+1]
	}
	n, err := r.reader.Read(p)
	if int64(n) > r.remaining {
		return 0, tagSizeError(r.name)
	}
	r.remaining -= int64(n)
	return n, err
}

func tagSizeError(name string) error {
	return problem(name, 0, ErrTagFileTooLarge, "%s", ErrTagFileTooLarge)
}

// readLine has no fixed line length limit and handles LF, CRLF, and CR.
// Every discard consumes bytes already returned by Peek.
func readLine(in *bufio.Reader) (string, error) {
	var line strings.Builder
	for {
		if _, err := in.Peek(1); err != nil {
			if err == io.EOF && line.Len() != 0 {
				return line.String(), nil
			}
			return "", err
		}
		chunk, _ := in.Peek(in.Buffered())
		end := bytes.IndexAny(chunk, "\r\n")
		if end < 0 {
			_, _ = line.Write(chunk)
			_, _ = in.Discard(len(chunk))
			continue
		}
		cr := chunk[end] == '\r'
		_, _ = line.Write(chunk[:end])
		_, _ = in.Discard(end + 1)
		if cr {
			next, err := in.Peek(1)
			if err != nil && err != io.EOF {
				return "", err
			}
			if len(next) != 0 && next[0] == '\n' {
				_, _ = in.Discard(1)
			}
		}
		return line.String(), nil
	}
}

func (f bagFormat) textReader(raw *bufio.Reader) (io.Reader, error) {
	switch f.encoding {
	case "iso-8859-1":
		return charmap.ISO8859_1.NewDecoder().Reader(raw), nil
	case "utf-16", "utf-16be", "utf-16le":
		var order binary.ByteOrder = binary.BigEndian
		bom, err := raw.Peek(2)
		if err != nil && err != io.EOF {
			return nil, err
		}
		switch f.encoding {
		case "utf-16":
			switch {
			case bytes.Equal(bom, []byte{0xfe, 0xff}):
			case bytes.Equal(bom, []byte{0xff, 0xfe}):
				order = binary.LittleEndian
			default:
				return nil, errMissingUTF16BOM
			}
			_, _ = raw.Discard(2)
		case "utf-16le":
			order = binary.LittleEndian
		}
		return transform.NewReader(raw, &utf16Decoder{order: order}), nil
	default:
		return raw, nil
	}
}

var (
	errMalformedUTF16  = errors.New("malformed UTF-16")
	errMissingUTF16BOM = errors.New("UTF-16 requires a byte order mark")
)

// utf16Decoder rejects unpaired surrogates and truncated code units.
type utf16Decoder struct {
	transform.NopResetter
	order binary.ByteOrder
}

func (t *utf16Decoder) Transform(dst, src []byte, atEOF bool) (written, read int, err error) {
	for read < len(src) {
		remaining := src[read:]
		size := 2
		if len(remaining) < size {
			break
		}
		r := rune(t.order.Uint16(remaining))
		if utf16.IsSurrogate(r) {
			size = 4
			if len(remaining) < size {
				break
			}
			r = utf16.DecodeRune(r, rune(t.order.Uint16(remaining[2:])))
			if r == utf8.RuneError {
				return written, read, errMalformedUTF16
			}
		}
		if len(dst)-written < utf8.RuneLen(r) {
			return written, read, transform.ErrShortDst
		}
		written += utf8.EncodeRune(dst[written:], r)
		read += size
	}
	if read == len(src) {
		return written, read, nil
	}
	if atEOF {
		return written, read, errMalformedUTF16
	}
	return written, read, transform.ErrShortSrc
}

func (r *bagReader) lines(ctx context.Context, name string, optional bool) iter.Seq2[string, error] {
	return func(yield func(string, error) bool) {
		if err := ctx.Err(); err != nil {
			yield("", err)
			return
		}
		if optional && r.root.entry(name) == nil {
			return
		}
		if err := r.root.requireRegular(name); err != nil {
			yield("", err)
			return
		}
		file, err := r.fsys.Open(name)
		if err != nil {
			yield("", err)
			return
		}
		raw := limitTag(file, name, r.maxTagFileBytes)
		if r.raw != nil {
			// Capture the original encoding and line endings before decoding.
			var saved bytes.Buffer
			raw = io.TeeReader(raw, &saved)
			defer func() { r.raw[name] = saved.Bytes() }()
		} else if writers := r.parsed.hashers(name); len(writers) != 0 {
			raw = io.TeeReader(raw, io.MultiWriter(writers...))
		}
		reader, err := r.textReader(bufio.NewReader(contextReader{ctx: ctx, reader: raw}))
		if err != nil {
			_ = file.Close()
			if errors.Is(err, errMissingUTF16BOM) {
				err = problem(name, 0, ErrInvalidBag, "%v", err)
			}
			yield("", err)
			return
		}
		in := bufio.NewReader(reader)
		for number := 1; ; number++ {
			if err := ctx.Err(); err != nil {
				_ = file.Close()
				yield("", err)
				return
			}
			line, err := readLine(in)
			if err != nil {
				closeErr := file.Close()
				switch {
				case errors.Is(err, errMalformedUTF16):
					yield("", problem(name, number, ErrInvalidBag, "%s: %v", r.Encoding, err))
				case err == io.EOF: //nolint:errorlint // io.Reader uses the exact EOF sentinel.
					if closeErr != nil {
						yield("", fmt.Errorf("%s: %w", name, closeErr))
					}
				default:
					yield("", fmt.Errorf("%s: %w", name, err))
				}
				return
			}
			if !utf8.ValidString(line) || ((r.encoding == "ascii" || r.encoding == "us-ascii") && !isASCII(line)) {
				_ = file.Close()
				yield("", problem(name, number, ErrInvalidBag, "invalid %s text", r.Encoding))
				return
			}
			if number == 1 && strings.HasPrefix(line, "\ufeff") {
				if !r.legacy() {
					_ = file.Close()
					yield("", problem(name, number, ErrInvalidBag, "unexpected byte order mark in %s text", r.Encoding))
					return
				}
				line = strings.TrimPrefix(line, "\ufeff")
			}
			if !yield(line, nil) {
				_ = file.Close()
				return
			}
		}
	}
}

func isASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// MetadataField is one ordered entry from the bag's metadata tag file.
// A repeated label is represented by multiple entries.
// Writers normalize line endings to LF and reject continuation lines
// starting with a space or tab. Legacy bags also cannot preserve surrounding
// whitespace on the first line or blank continuation lines.
type MetadataField struct {
	Label string
	Value string
}

func (r *bagReader) readMetadata(ctx context.Context) ([]MetadataField, error) {
	name := r.metadataName()
	var fields []MetadataField
	var continuation strings.Builder
	number := 0
	for line, err := range r.lines(ctx, name, true) {
		if err != nil {
			return nil, err
		}
		number++
		if r.legacy() && strings.TrimSpace(line) == "" {
			continue
		}
		if len(fields) != 0 && (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) {
			field := &fields[len(fields)-1]
			if !r.legacy() && strings.EqualFold(field.Label, "Payload-Oxum") {
				return nil, problem(name, number, ErrInvalidBag, "invalid Payload-Oxum continuation")
			}
			if continuation.Len() == 0 {
				continuation.WriteString(field.Value)
			}
			continuation.WriteByte('\n')
			continuation.WriteString(strings.TrimLeft(line, " \t"))
			field.Value = continuation.String()
			continue
		}
		continuation.Reset()
		label, value, ok := strings.Cut(line, ":")
		if r.legacy() {
			label = strings.TrimSpace(label)
			value = strings.TrimSpace(value)
		} else {
			if strings.TrimSpace(label) != label || len(value) == 0 || !strings.ContainsRune(" \t", rune(value[0])) {
				return nil, problem(name, number, ErrInvalidBag, "invalid metadata field")
			}
			value = value[1:]
		}
		if !ok || label == "" {
			return nil, problem(name, number, ErrInvalidBag, "invalid metadata field")
		}
		fields = append(fields, MetadataField{Label: label, Value: value})
	}
	return fields, nil
}

// PayloadOxum is the payload size in bytes and the number of payload files.
type PayloadOxum struct {
	Bytes uint64
	Files uint64
}

func (o *PayloadOxum) addFile(path string, size int64) error {
	if size < 0 {
		return problem(path, 0, ErrInvalidSourcePath, "invalid payload size")
	}
	if uint64(size) > math.MaxUint64-o.Bytes {
		return problem(path, 0, ErrInvalidSourcePath, "payload size exceeds Payload-Oxum range")
	}
	o.Bytes += uint64(size)
	o.Files++
	return nil
}

func (r *bagReader) readOxum(ctx context.Context) (*PayloadOxum, error) {
	fields, err := r.readMetadata(ctx)
	if err != nil {
		return nil, err
	}
	return r.parseOxum(fields)
}

func (f bagFormat) parseOxum(fields []MetadataField) (*PayloadOxum, error) {
	var oxum *PayloadOxum
	for _, field := range fields {
		if !strings.EqualFold(field.Label, "Payload-Oxum") {
			continue
		}
		if oxum != nil {
			if f.legacy() {
				break
			}
			return nil, problem(f.metadataName(), 0, ErrInvalidBag, "duplicate Payload-Oxum")
		}
		octets, files, ok := strings.Cut(field.Value, ".")
		nBytes, byteErr := strconv.ParseUint(octets, 10, 64)
		nFiles, fileErr := strconv.ParseUint(files, 10, 64)
		if !ok || byteErr != nil || fileErr != nil {
			return nil, problem(f.metadataName(), 0, ErrInvalidBag, "invalid Payload-Oxum")
		}
		oxum = &PayloadOxum{Bytes: nBytes, Files: nFiles}
	}
	return oxum, nil
}

// FetchEntry describes one fetch.txt entry. Size is the decimal number of
// octets, or the empty string if unspecified. Path is relative to the bag root.
type FetchEntry struct {
	URI         string
	Size        string
	Path        string
	Outstanding bool
}

func (r *bagReader) readFetch(ctx context.Context) ([]FetchEntry, error) {
	const name = "fetch.txt"
	var entries []FetchEntry
	number := 0
	for line, err := range r.lines(ctx, name, true) {
		if err != nil {
			return nil, err
		}
		number++
		if r.legacy() {
			line = strings.TrimLeftFunc(line, unicode.IsSpace)
		}
		uri, rest := cutField(line)
		size, encoded := cutField(rest)
		parsed, err := url.Parse(uri)
		if err != nil || !parsed.IsAbs() || strings.ContainsRune(uri, '\\') || !r.legacy() && !validFetchURI(uri) {
			return nil, problem(name, number, ErrInvalidBag, "invalid absolute URI %q", uri)
		}
		if size == "-" {
			size = ""
		} else if size == "" || strings.ContainsFunc(size, func(r rune) bool { return r < '0' || r > '9' }) {
			return nil, problem(name, number, ErrInvalidBag, "invalid file size %q", size)
		}
		path, err := r.decodePath(encoded)
		if err != nil {
			return nil, problem(name, number, ErrInvalidBag, "%v", err)
		}
		if !strings.HasPrefix(path, "data/") {
			return nil, problem(name, number, ErrInvalidBag, "%q is not a payload path", path)
		}
		entries = append(entries, FetchEntry{URI: uri, Size: size, Path: path})
	}
	return entries, nil
}

// url.Parse accepts unescaped characters and malformed percent escapes in
// opaque URIs and raw queries. RFC 3986 absolute-URI also excludes fragments.
func validFetchURI(uri string) bool {
	if !isASCII(uri) || strings.ContainsAny(uri, " #\"<>^`{|}") {
		return false
	}
	_, err := url.PathUnescape(uri)
	return err == nil
}
