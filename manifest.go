package bagit

import (
	"context"
	"crypto"
	"crypto/fips140"
	_ "crypto/md5"  // #nosec G501 -- Register MD5 for legacy BagIt manifests.
	_ "crypto/sha1" // #nosec G505 -- Register SHA-1 for legacy BagIt manifests.
	_ "crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// ChecksumError describes a manifest entry whose recorded checksum differs
// from the checksum of the file.
type ChecksumError struct {
	Manifest  string
	Algorithm string
	Path      string
	Expected  string
	Actual    string
}

func (e *ChecksumError) Error() string {
	return fmt.Sprintf("%s: checksum mismatch for %q (expected %s, got %s)", e.Manifest, e.Path, e.Expected, e.Actual)
}

func (e *ChecksumError) Unwrap() error { return ErrInvalidBag }

// Manifest is a payload or tag checksum manifest. Entries are in file order.
type Manifest struct {
	Name      string
	Algorithm string
	Tag       bool
	Entries   []ManifestEntry
}

// ManifestEntry contains the decoded bag-relative path and its hex digest.
type ManifestEntry struct {
	Path   string
	Digest string
}

type checksum struct {
	manifest string
	hash     crypto.Hash
	digest   string
}

func checksumAlgorithm(algorithm string) crypto.Hash {
	// In strict mode these hashes can panic on Sum, even for an empty file.
	// Reject them during planning, before CreateInPlace moves any inputs.
	if (algorithm == "md5" || algorithm == "sha1") && fips140.Enforced() {
		return 0
	}
	switch algorithm {
	case "sha224":
		return crypto.SHA224
	case "sha256":
		return crypto.SHA256
	case "sha384":
		return crypto.SHA384
	case "sha512":
		return crypto.SHA512
	case "md5":
		return crypto.MD5
	case "sha1":
		return crypto.SHA1
	default:
		return 0
	}
}

func manifestHeader(name string) Manifest {
	tag := strings.HasPrefix(name, "tagmanifest-")
	prefix := "manifest-"
	if tag {
		prefix = "tagmanifest-"
	}
	algorithm, _ := manifestAlgorithm(name, prefix)
	return Manifest{Name: name, Algorithm: algorithm, Tag: tag}
}

// scanManifest reuses seen to recognize duplicates within a manifest. The
// caller decides whether to collect the entries or resolve them as they arrive.
func (r *bagReader) scanManifest(ctx context.Context, m Manifest, seen map[string]string, visit func(ManifestEntry) error) error {
	name, algorithm := m.Name, m.Algorithm
	kind := checksumAlgorithm(algorithm)
	if kind == 0 {
		return problem(name, 0, ErrUnsupportedAlgorithm, "unsupported checksum algorithm %q", algorithm)
	}
	clear(seen)
	var checksumBytes [sha512.Size]byte
	digestLength := hex.EncodedLen(kind.Size())
	lineNumber := 0
	for line, err := range r.lines(ctx, name, false) {
		if err != nil {
			return err
		}
		lineNumber++
		if r.legacy() {
			// Allow indentation, but the path extends to the end of the line.
			line = strings.TrimLeftFunc(line, unicode.IsSpace)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
		}
		digest, encodedPath := cutField(line)
		if r.legacy() {
			encodedPath = strings.TrimPrefix(encodedPath, "*")
		}
		path, err := r.decodePath(encodedPath)
		if err != nil {
			return problem(name, lineNumber, ErrInvalidBag, "%v", err)
		}
		if len(digest) != digestLength {
			return problem(name, lineNumber, ErrInvalidBag, "invalid %s checksum", algorithm)
		}
		if _, err := hex.Decode(checksumBytes[:], []byte(digest)); err != nil {
			return problem(name, lineNumber, ErrInvalidBag, "invalid %s checksum", algorithm)
		}
		digest = strings.ToLower(digest)
		if previous, exists := seen[path]; exists {
			if r.Version != "1.0" && previous == digest {
				continue
			}
			return problem(name, lineNumber, ErrInvalidBag, "duplicate entry for %q", path)
		}
		seen[path] = digest
		if err := visit(ManifestEntry{Path: path, Digest: digest}); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func sortedKeys[V any](m map[string]V) []string {
	if len(m) == 0 {
		return nil
	}
	keys := slices.AppendSeq(make([]string, 0, len(m)), maps.Keys(m))
	slices.Sort(keys)
	return keys
}

func checkCoverage[V any](ctx context.Context, name string, paths []string, entries map[string]V, report *reportBuilder) error {
	for _, path := range paths {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, ok := entries[path]; !ok {
			if report != nil {
				report.gap(name, path)
				continue
			}
			if name == "" {
				name = "payload manifests"
			}
			return problem(name, 0, ErrInvalidBag, "missing entry for %q", path)
		}
	}
	return nil
}

// parsedTagChecksums hashes raw tag bytes while their contents are parsed.
// It retains only the hash states, including for large payload manifests.
type parsedTagChecksums struct {
	algorithms []crypto.Hash
	files      map[string]map[crypto.Hash]hash.Hash
}

func (p *parsedTagChecksums) setAlgorithms(manifests []string) {
	for _, name := range manifests {
		algorithm, _ := manifestAlgorithm(name, "tagmanifest-")
		if kind := checksumAlgorithm(algorithm); kind != 0 {
			p.algorithms = append(p.algorithms, kind)
		}
	}
	if len(p.algorithms) > 0 {
		p.files = make(map[string]map[crypto.Hash]hash.Hash)
	}
}

func (p *parsedTagChecksums) hashers(path string) []io.Writer {
	if p == nil || len(p.algorithms) == 0 {
		return nil
	}
	file := make(map[crypto.Hash]hash.Hash, len(p.algorithms))
	writers := make([]io.Writer, 0, len(p.algorithms))
	for _, algorithm := range p.algorithms {
		h := algorithm.New()
		file[algorithm] = h
		writers = append(writers, h)
	}
	p.files[path] = file
	return writers
}

func (r *checkResult) verifyChecksums(ctx context.Context, fsys fs.FS, workers int, report *reportBuilder) error {
	paths := sortedKeys(r.index)
	verify := func(path string, copier *checksumCopier) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if hashes := r.parsed.files[path]; hashes != nil {
			for _, entry := range r.index[path] {
				if err := copier.checkDigest(path, entry, hashes[entry.hash]); err != nil {
					return err
				}
			}
			return nil
		}
		return copier.copy(ctx, io.Discard, fsys, path, r.index[path])
	}
	workers = min(workers, len(paths))
	if workers < 2 {
		copier := newChecksumCopier()
		copier.report = report
		for _, path := range paths {
			if err := verify(path, copier); err != nil {
				return err
			}
		}
		return ctx.Err()
	}

	// Start work in path order and let earlier checks finish on failure.
	// This reports the same first failing path as serial verification.
	var group sync.WaitGroup
	var queue sync.Mutex
	next, stop := 0, len(paths)
	var firstErr error
	for range workers {
		group.Go(func() {
			copier := newChecksumCopier()
			copier.report = report
			for {
				queue.Lock()
				i := next
				if i >= stop {
					queue.Unlock()
					return
				}
				next++
				queue.Unlock()
				if err := verify(paths[i], copier); err != nil {
					queue.Lock()
					if i < stop {
						stop, firstErr = i, err
					}
					queue.Unlock()
					return
				}
			}
		})
	}
	group.Wait()
	if firstErr != nil {
		return firstErr
	}
	return ctx.Err()
}

// checksumCopier reuses buffers and hash state across a sequence of files.
// Each verification worker or serial file walk owns its copier.
type checksumCopier struct {
	buffer []byte
	hashes map[crypto.Hash]hash.Hash
	active []hash.Hash
	source contextReader
	sum    [sha512.Size]byte
	report *reportBuilder
}

func newChecksumCopier() *checksumCopier {
	return &checksumCopier{buffer: make([]byte, 32*1024), hashes: make(map[crypto.Hash]hash.Hash)}
}

// Write feeds the current file's digests without building a new MultiWriter
// for each file. The hash.Hash contract guarantees complete writes.
func (c *checksumCopier) Write(p []byte) (int, error) {
	for _, h := range c.active {
		_, _ = h.Write(p)
	}
	return len(p), nil
}

// Each file has at most one digest per algorithm. Keep the active hashes
// in request order so callers can pair results with their manifest entries.
func (c *checksumCopier) addHash(kind crypto.Hash) {
	h := c.hashes[kind]
	if h == nil {
		h = kind.New()
		c.hashes[kind] = h
	} else {
		h.Reset()
	}
	c.active = append(c.active, h)
}

func (c *checksumCopier) copy(ctx context.Context, dst io.Writer, fsys fs.FS, path string, expected []checksum) error {
	c.active = c.active[:0]
	for _, entry := range expected {
		c.addHash(entry.hash)
	}
	if _, err := c.stream(ctx, dst, fsys, path); err != nil {
		return err
	}
	for i, entry := range expected {
		if err := c.checkDigest(path, entry, c.active[i]); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (c *checksumCopier) hashFile(ctx context.Context, dst io.Writer, fsys fs.FS, path string, algorithms []string) (map[string]string, int64, error) {
	c.active = c.active[:0]
	for _, algorithm := range algorithms {
		c.addHash(checksumAlgorithm(algorithm))
	}
	size, err := c.stream(ctx, dst, fsys, path)
	if err != nil {
		return nil, 0, err
	}
	result := make(map[string]string, len(algorithms))
	for i, algorithm := range algorithms {
		result[algorithm] = hex.EncodeToString(c.active[i].Sum(c.sum[:0]))
	}
	return result, size, nil
}

func (c *checksumCopier) stream(ctx context.Context, dst io.Writer, fsys fs.FS, path string) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	file, err := fsys.Open(path)
	if err != nil {
		return 0, err
	}
	var writer io.Writer = c
	if len(c.active) == 0 {
		writer = dst
	} else if dst != io.Discard {
		writer = io.MultiWriter(dst, c)
	} else if len(c.active) == 1 {
		writer = c.active[0]
	}
	c.source = contextReader{ctx: ctx, reader: file}
	size, copyErr := io.CopyBuffer(writer, &c.source, c.buffer)
	c.source = contextReader{}
	if err := errors.Join(copyErr, file.Close(), ctx.Err()); err != nil {
		return 0, fmt.Errorf("reading %q: %w", path, err)
	}
	return size, nil
}

func (c *checksumCopier) checkDigest(path string, entry checksum, h hash.Hash) error {
	var encoded [2 * sha512.Size]byte
	sum := h.Sum(c.sum[:0])
	actual := encoded[:hex.Encode(encoded[:], sum)]
	if string(actual) != entry.digest {
		issue := ChecksumError{Manifest: entry.manifest, Algorithm: entry.algorithm(), Path: path, Expected: entry.digest, Actual: string(actual)}
		if c.report == nil {
			return &issue
		}
		c.report.mismatch(issue)
	}
	return nil
}

func (entry checksum) algorithm() string {
	algorithm, _ := manifestAlgorithm(strings.TrimPrefix(entry.manifest, "tag"), "manifest-")
	return algorithm
}

func cutField(line string) (field, rest string) {
	i := strings.IndexAny(line, " \t")
	if i < 0 {
		return line, ""
	}
	return line[:i], strings.TrimLeft(line[i:], " \t")
}

var (
	lineBreakEscapes = strings.NewReplacer("\r", "%0D", "\n", "%0A")
	rfcPathEscapes   = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
)

func (f bagFormat) encodePath(path string) (string, error) {
	escapes := lineBreakEscapes
	if f.escapesPercent() {
		escapes = rfcPathEscapes
	}
	encoded := escapes.Replace(path)
	// Field separators and the legacy binary marker can consume part of
	// a tag filename even if its percent escapes round-trip correctly.
	field := strings.TrimLeft(encoded, " \t")
	if f.legacy() {
		field = strings.TrimPrefix(field, "*")
	}
	decoded, err := f.decodePath(field)
	if err != nil || decoded != path {
		return "", problem(path, 0, ErrInvalidSourcePath, "cannot represent path in BagIt %s", f.Version)
	}
	return encoded, nil
}

func (f bagFormat) decodePath(encoded string) (string, error) {
	if f.legacy() {
		for strings.HasPrefix(encoded, "./") {
			encoded = encoded[2:]
		}
	}
	if !fs.ValidPath(encoded) || encoded == "." || strings.ContainsRune(encoded, 0) {
		return "", fmt.Errorf("invalid file path %q", encoded)
	}
	if !strings.ContainsRune(encoded, '%') {
		return encoded, nil
	}

	escapePercent := f.escapesPercent()
	var path strings.Builder
	remaining := encoded
	for {
		before, after, escaped := strings.Cut(remaining, "%")
		path.WriteString(before)
		if !escaped {
			return path.String(), nil
		}
		switch {
		case escapePercent && strings.HasPrefix(after, "25"):
			path.WriteByte('%')
		case strings.HasPrefix(after, "0D"), strings.HasPrefix(after, "0d"):
			path.WriteByte('\r')
		case strings.HasPrefix(after, "0A"), strings.HasPrefix(after, "0a"):
			path.WriteByte('\n')
		default:
			if !escapePercent {
				path.WriteByte('%')
				remaining = after
				continue
			}
			return "", fmt.Errorf("invalid percent escape in file path %q", encoded)
		}
		remaining = after[2:]
	}
}
