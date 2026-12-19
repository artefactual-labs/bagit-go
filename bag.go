package bagit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
)

// Bag is a read-only view of a filesystem rooted at a BagIt directory.
// Keep the filesystem stable for the duration of a check.
type Bag struct {
	fsys fs.FS
	opts OpenOptions
}

// PayloadManifestCoverage specifies how payload manifests cover the inventory.
type PayloadManifestCoverage uint8

const (
	// PayloadCoverageByVersion uses per-manifest coverage for BagIt 1.0 and
	// combined coverage for earlier versions.
	PayloadCoverageByVersion PayloadManifestCoverage = iota
	// PayloadCoveragePerManifest requires every payload manifest to list
	// every payload file.
	PayloadCoveragePerManifest
	// PayloadCoverageCombined requires every payload file to be listed by
	// at least one payload manifest, matching bagit-python's payload coverage
	// rule. BagIt 1.0 fetch targets still require an entry in each manifest.
	PayloadCoverageCombined
)

// PathEscaping specifies how to encode and decode paths in manifests and
// how to decode paths in fetch.txt.
type PathEscaping uint8

const (
	// PathEscapingByVersion uses RFC 8493 escaping for BagIt 1.0 and
	// line-break escaping for earlier versions.
	PathEscapingByVersion PathEscaping = iota
	// PathEscapingRFC8493 escapes CR, LF, and percent signs and rejects
	// other percent sequences when reading.
	PathEscapingRFC8493
	// PathEscapingLineBreaksOnly escapes CR and LF and preserves other
	// percent sequences literally, matching bagit-python's manifest paths.
	// Writers reject literal %0D and %0A in either case under this option.
	PathEscapingLineBreaksOnly
)

// OpenOptions selects independent reading and verification rules for a bag.
type OpenOptions struct {
	// PayloadCoverage overrides the version's payload manifest coverage rule.
	PayloadCoverage PayloadManifestCoverage
	// PathEscaping overrides the version's filename escaping convention.
	PathEscaping PathEscaping
	// VerificationWorkers bounds simultaneous file reads during checksum
	// verification. Values below two select serial verification. Higher
	// values require a filesystem that supports concurrent reads.
	VerificationWorkers int
	// MaxTagFileBytes limits the raw bytes read per standard text tag file.
	// Zero limits only the two-line bagit.txt declaration to 64 KiB.
	// Payloads and custom tag files are streamed without this limit.
	MaxTagFileBytes int64
}

// Open checks the declaration of a BagIt package rooted at fsys.
// The caller keeps fsys open while using the returned [Bag].
// Call [Bag.Verify] to check completeness and checksums.
func Open(fsys fs.FS) (*Bag, error) {
	return OpenWithOptions(fsys, OpenOptions{})
}

// OpenWithOptions is like [Open] with explicit reading and verification rules.
// The zero value of [OpenOptions] uses the defaults for the declared version.
func OpenWithOptions(fsys fs.FS, opts OpenOptions) (*Bag, error) {
	if fsys == nil {
		return nil, &fs.PathError{Op: "open", Path: ".", Err: fs.ErrInvalid}
	}
	if opts.PayloadCoverage > PayloadCoverageCombined {
		return nil, fmt.Errorf("%w: unknown payload manifest coverage %d", fs.ErrInvalid, opts.PayloadCoverage)
	}
	if opts.PathEscaping > PathEscapingLineBreaksOnly {
		return nil, fmt.Errorf("%w: unknown path escaping convention %d", fs.ErrInvalid, opts.PathEscaping)
	}
	if opts.MaxTagFileBytes < 0 {
		return nil, fmt.Errorf("%w: negative tag file size limit", fs.ErrInvalid)
	}
	b := &Bag{fsys: fsys, opts: opts}
	if _, err := b.reader(context.Background(), readForInspection); err != nil {
		return nil, err
	}
	return b, nil
}

// Declaration reads the bag version and declared tag file encoding.
func (b *Bag) Declaration() (Declaration, error) {
	reader, err := b.reader(context.Background(), readForInspection)
	return reader.Declaration, err
}

// Metadata reads the bag's metadata fields in file order, including repeated
// fields. An absent metadata file is reported as an empty result.
func (b *Bag) Metadata(ctx context.Context) ([]MetadataField, error) {
	reader, err := b.reader(ctx, readForInspection)
	if err != nil {
		return nil, err
	}
	return reader.readMetadata(ctx)
}

// Manifests reads the payload and tag manifests without checking file coverage.
func (b *Bag) Manifests(ctx context.Context) ([]Manifest, error) {
	reader, err := b.reader(ctx, readForInspection)
	if err != nil {
		return nil, err
	}
	payload, tags := reader.root.manifests()
	var manifests []Manifest
	seen := make(map[string]string)
	for _, name := range slices.Concat(payload, tags) {
		manifest := manifestHeader(name)
		err := reader.scanManifest(ctx, manifest, seen, func(entry ManifestEntry) error {
			manifest.Entries = append(manifest.Entries, entry)
			return nil
		})
		if err != nil {
			return nil, err
		}
		manifests = append(manifests, manifest)
	}
	return manifests, ctx.Err()
}

// TagFiles lists regular files outside data, including unlisted tag files.
// To enforce a policy on symlinks or special files, walk the source with
// [fs.WalkDir] and check each entry's type.
func (b *Bag) TagFiles(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var files []string
	err := fs.WalkDir(b.fsys, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if path == "data" && entry.IsDir() {
			return fs.SkipDir
		}
		if !fs.ValidPath(path) || strings.ContainsRune(path, 0) {
			return problem(path, 0, ErrInvalidSourcePath, "invalid source path")
		}
		if path != "data" && entry.Type().IsRegular() {
			files = append(files, path)
		}
		return nil
	})
	return files, err
}

// FetchEntries reads fetch.txt and reports which targets are absent. It works
// before the bag is complete and performs no network operations. After
// retrieving outstanding files, reopen the bag and call [Bag.Verify].
func (b *Bag) FetchEntries(ctx context.Context) ([]FetchEntry, error) {
	reader, err := b.reader(ctx, readForInspection)
	if err != nil {
		return nil, err
	}
	entries, err := reader.readFetch(ctx)
	if err != nil || len(entries) == 0 {
		return entries, err
	}
	payload, err := reader.root.payload(b.fsys)
	if errors.Is(err, fs.ErrNotExist) {
		for i := range entries {
			entries[i].Outstanding = true
		}
		return entries, ctx.Err()
	}
	if err != nil {
		return nil, err
	}
	files, err := listPayload(ctx, payload, nil)
	if err != nil {
		return nil, err
	}
	for i, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		found, err := files.match(entry.Path)
		if err != nil {
			return nil, err
		}
		entries[i].Outstanding = found == ""
	}
	return entries, ctx.Err()
}

// Payload returns a filesystem view of the bag's data directory. The view
// inherits the source filesystem's symlink behavior, which can allow links to
// resolve outside the payload directory.
// Call [Bag.CheckCompleteness] or [Bag.Verify] to check the contents. Use
// [Bag.ExtractPayload] for a verified copy in a separate directory.
// For ZIP bags, keep the source reader available while using the filesystem.
func (b *Bag) Payload() (fs.FS, error) {
	root, err := fs.ReadDir(b.fsys, ".")
	if err != nil {
		return nil, err
	}
	return bagRoot(root).payload(b.fsys)
}

// CheckPayloadOxum compares the recorded payload size and file count with the
// filesystem using only file metadata. It returns ErrMissingOxum when the field
// is absent.
func (b *Bag) CheckPayloadOxum(ctx context.Context) error {
	reader, err := b.reader(ctx, readForInspection)
	if err != nil {
		return err
	}
	expected, err := reader.readOxum(ctx)
	if err != nil {
		return err
	}
	if expected == nil {
		return ErrMissingOxum
	}
	payload, err := reader.root.payload(b.fsys)
	if err != nil {
		return err
	}
	var actual PayloadOxum
	if err := walkPayload(ctx, payload, &actual, nil); err != nil {
		return err
	}
	return expected.check(actual, nil)
}

// PayloadOxum reads the recorded payload size and file count. It returns a nil
// value and nil error when the field is absent.
func (b *Bag) PayloadOxum(ctx context.Context) (*PayloadOxum, error) {
	reader, err := b.reader(ctx, readForInspection)
	if err != nil {
		return nil, err
	}
	return reader.readOxum(ctx)
}

// CheckCompleteness checks the declaration, required files, manifests, and
// optional tag files. It does not read payload file contents or verify checksums.
func (b *Bag) CheckCompleteness(ctx context.Context) error {
	_, err := b.check(ctx, readForInspection, nil)
	return err
}

// Verify checks completeness and verifies every listed checksum. It returns
// on the first error. Use [Bag.VerifyWithReport] to collect discrepancies.
func (b *Bag) Verify(ctx context.Context) error {
	return b.verify(ctx, nil)
}

func (b *Bag) verify(ctx context.Context, report *reportBuilder) error {
	result, err := b.check(ctx, readForVerification, report)
	if err != nil {
		return err
	}
	return result.verifyChecksums(ctx, b.fsys, b.opts.VerificationWorkers, report)
}

// Verification needs the tag hashes. A snapshot retains the original tag
// bytes and payload inventory instead. Completeness checks retain neither.
type checkResult struct {
	index    map[string][]checksum
	parsed   *parsedTagChecksums
	snapshot *UpdateBaseline
}

func (b *Bag) check(ctx context.Context, mode readMode, report *reportBuilder) (*checkResult, error) {
	reader, err := b.reader(ctx, mode)
	if err != nil {
		return nil, err
	}
	manifests, tagManifests := reader.root.manifests()
	payload, err := reader.root.payload(b.fsys)
	if err != nil {
		return nil, err
	}
	fields, err := reader.readMetadata(ctx)
	if err != nil {
		return nil, err
	}
	oxum, err := reader.parseOxum(fields)
	if err != nil {
		return nil, err
	}
	// A snapshot needs valid file sizes even if the original bag omitted
	// Payload-Oxum. Check them during the same walk that collects the paths.
	var actual *PayloadOxum
	if oxum != nil || mode == readForUpdate {
		actual = &PayloadOxum{}
	}
	files, err := listPayload(ctx, payload, actual)
	if err != nil {
		return nil, err
	}
	if oxum != nil {
		if err := oxum.check(*actual, report); err != nil {
			return nil, err
		}
	}
	fetch, err := reader.readFetch(ctx)
	if err != nil {
		return nil, err
	}
	fetchPaths, err := reader.checkFetch(fetch, files, report)
	if err != nil {
		return nil, err
	}
	perManifest := reader.perManifestCoverage()
	if len(manifests) == 0 {
		return nil, problem("", 0, ErrInvalidBag, "no payload manifest found")
	}
	var index map[string][]checksum
	var covered map[string]struct{}
	if mode != readForInspection {
		index = make(map[string][]checksum, len(files.exact))
	} else if !perManifest {
		covered = make(map[string]struct{}, len(files.exact))
	}
	check := manifestCheck{
		resolve: files.match, index: index, report: report,
		seen: make(map[string]string, len(files.exact)), found: make(map[string]struct{}, len(files.exact)),
	}
	for _, name := range manifests {
		if err := reader.resolveManifest(ctx, name, &check); err != nil {
			return nil, err
		}
		if perManifest {
			if err := checkPayloadCoverage(ctx, name, files.exact, check.found, report); err != nil {
				return nil, err
			}
			continue
		}
		if err := checkCoverage(ctx, name, fetchPaths, check.found, report); err != nil {
			return nil, err
		}
		if covered != nil {
			maps.Copy(covered, check.found)
		}
	}
	if !perManifest {
		if covered != nil {
			err = checkPayloadCoverage(ctx, "", files.exact, covered, report)
		} else {
			err = checkPayloadCoverage(ctx, "", files.exact, index, report)
		}
		if err != nil {
			return nil, err
		}
	}
	if len(tagManifests) != 0 {
		if err := reader.checkTagManifests(ctx, tagManifests, manifests, index, report); err != nil {
			return nil, err
		}
	}
	result := &checkResult{index: index, parsed: reader.parsed}
	if mode == readForUpdate {
		result.snapshot = &UpdateBaseline{
			format: reader.bagFormat, entries: index, files: files.exact,
			fields: fields, fetch: fetch, raw: reader.raw, payload: manifests, tags: tagManifests,
		}
	}
	return result, ctx.Err()
}

func (r *bagReader) checkTagManifests(ctx context.Context, tagManifests, manifests []string, index map[string][]checksum, report *reportBuilder) error {
	resolver := &tagResolver{fsys: r.fsys, dirs: map[string][]fs.DirEntry{".": r.root}}
	check := manifestCheck{
		resolve: func(path string) (string, error) { return resolver.match(ctx, path) },
		index:   index, report: report, seen: make(map[string]string), found: make(map[string]struct{}),
	}
	var requiredTags []string
	if !r.legacy() {
		requiredTags = manifests
	}
	for _, name := range tagManifests {
		if err := r.resolveManifest(ctx, name, &check); err != nil {
			return err
		}
		if err := checkCoverage(ctx, name, requiredTags, check.found, report); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (r *bagReader) checkFetch(fetch []FetchEntry, files *payloadPaths, report *reportBuilder) ([]string, error) {
	if r.legacy() {
		return nil, nil
	}
	var fetchPaths []string
	for i, entry := range fetch {
		path, err := files.match(entry.Path)
		if err != nil {
			return nil, fmt.Errorf("fetch.txt:%d: %w", i+1, err)
		}
		if path == "" {
			if report != nil {
				report.outstanding[entry.Path] = struct{}{}
				report.missing[entry.Path] = struct{}{}
				continue
			}
			return nil, problem("fetch.txt", i+1, ErrInvalidBag, "%q is not a payload file in the bag", entry.Path)
		}
		if !r.perManifestCoverage() {
			fetchPaths = append(fetchPaths, path)
		}
	}
	if report != nil {
		slices.Sort(fetchPaths)
		fetchPaths = slices.Compact(fetchPaths)
	}

	return fetchPaths, nil
}

// seen and found are reused across manifests. They differ when a name
// resolves to another Unicode spelling or a reported file is absent.
type manifestCheck struct {
	resolve func(string) (string, error)
	index   map[string][]checksum
	report  *reportBuilder
	seen    map[string]string
	found   map[string]struct{}
}

func (r *bagReader) resolveManifest(ctx context.Context, name string, check *manifestCheck) error {
	manifest := manifestHeader(name)
	clear(check.found)
	report := check.report
	kind := checksumAlgorithm(manifest.Algorithm)
	// Match absent fetch targets by decoded spelling. There is no stored
	// filename to resolve until the target is present.
	var outstanding map[string]struct{}
	if report != nil && !manifest.Tag && len(report.outstanding) != 0 {
		outstanding = maps.Clone(report.outstanding)
	}
	err := r.scanManifest(ctx, manifest, check.seen, func(entry ManifestEntry) error {
		if !manifest.Tag && !strings.HasPrefix(entry.Path, "data/") {
			return problem(name, 0, ErrInvalidBag, "%q is not a payload path", entry.Path)
		}
		path, err := check.resolve(entry.Path)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if path == "" {
			if report != nil {
				report.missing[entry.Path] = struct{}{}
				delete(outstanding, entry.Path)
				return nil
			}
			if manifest.Tag {
				return fmt.Errorf("%s: %w", name, problem(entry.Path, 0, errors.Join(ErrInvalidBag, fs.ErrNotExist), "missing tag file"))
			}
			return problem(name, 0, ErrInvalidBag, "%q is not a file in the bag", entry.Path)
		}
		if _, duplicate := check.found[path]; duplicate {
			return problem(name, 0, ErrAmbiguousPath, "multiple entries match %q", path)
		}
		check.found[path] = struct{}{}
		if check.index != nil {
			check.index[path] = append(check.index[path], checksum{manifest: name, hash: kind, digest: entry.Digest})
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, path := range sortedKeys(outstanding) {
		report.gap(name, path)
	}
	return nil
}

func checkPayloadCoverage[V any](ctx context.Context, name string, inventory map[string]struct{}, covered map[string]V, report *reportBuilder) error {
	// Resolved paths are all in the inventory, so equal counts prove coverage.
	if len(covered) == len(inventory) {
		return nil
	}
	return checkCoverage(ctx, name, sortedKeys(inventory), covered, report)
}

func listPayload(ctx context.Context, fsys fs.FS, actual *PayloadOxum) (*payloadPaths, error) {
	files := &payloadPaths{exact: make(map[string]struct{})}
	if err := walkPayload(ctx, fsys, actual, func(path string) {
		files.exact["data/"+path] = struct{}{}
	}); err != nil {
		return nil, err
	}
	return files, nil
}

func walkPayload(ctx context.Context, fsys fs.FS, actual *PayloadOxum, visit func(string)) error {
	err := fs.WalkDir(fsys, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !fs.ValidPath(path) || strings.ContainsRune(path, 0) {
			return problem(path, 0, ErrInvalidSourcePath, "invalid source path")
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return problem(path, 0, ErrInvalidBag, "expected a regular file")
		}
		if actual != nil {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if err := actual.addFile(path, info.Size()); err != nil {
				return err
			}
		}
		if visit != nil {
			visit(path)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("data: %w", err)
	}
	return ctx.Err()
}

func (expected PayloadOxum) check(actual PayloadOxum, report *reportBuilder) error {
	if actual == expected {
		return nil
	}
	if report != nil {
		report.result.Oxum = &OxumMismatch{Expected: expected, Actual: actual}
		return nil
	}
	return problem("Payload-Oxum", 0, ErrInvalidBag, "expected %d.%d, found %d.%d", expected.Bytes, expected.Files, actual.Bytes, actual.Files)
}
