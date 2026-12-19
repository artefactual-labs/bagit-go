package bagit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/charmap"
	"golang.org/x/text/encoding/unicode"
)

// Changes describes all intentional changes to payload and custom tag files.
// Paths are bag-relative and use the spelling exposed by the filesystem.
// [UpdateBaseline.Update] regenerates the declaration, metadata, and manifests as needed.
type Changes struct {
	Added    []string
	Replaced []string
	Removed  []string
}

// UpdateOptions controls a staged update.
type UpdateOptions struct {
	// Version converts the bag to 0.97 or 1.0 using the target version's
	// manifest coverage and path escaping rules. An empty value or the
	// current version preserves the declaration and reader settings.
	// Conversion re-encodes existing fetch.txt paths. When adding or replacing
	// fetch.txt during conversion, supply paths in the target format.
	Version string
	// Metadata replaces the values for the supplied metadata labels.
	// Metadata and RemoveMetadata match labels using Unicode case folding.
	// Repeated values fill the original positions in order. Additional values
	// follow the last occurrence. New labels are appended in the supplied order.
	Metadata []MetadataField
	// RemoveMetadata names labels to remove before applying Metadata.
	RemoveMetadata []string
	// AddAlgorithms adds payload manifests alongside the original manifests.
	AddAlgorithms []string
	// AddTagAlgorithms adds tag manifests alongside the original tag manifests.
	// Adding algorithms requires BagIt 0.97 or later. Updates preserve existing
	// tag manifests in all supported versions.
	AddTagAlgorithms []string
}

// UpdateBaseline holds the original manifest checksums and metadata independently
// of the working directory. Retain the original bag so the same baseline can
// be reconstructed after interruption. Obtain one from [Bag.SnapshotForUpdate].
// Concurrent updates may share a baseline if each has its own private working
// directory. The zero value cannot be used to update a bag.
type UpdateBaseline struct {
	format  bagFormat
	entries map[string][]checksum
	files   map[string]struct{}
	raw     map[string][]byte
	fields  []MetadataField
	fetch   []FetchEntry
	payload []string
	tags    []string
}

// SnapshotForUpdate captures the file inventory, manifest checksums and
// metadata of a complete bag before the caller edits a working copy. It checks
// the recorded checksums of the tag files it reads, including the declaration,
// metadata, manifests and fetch.txt. [UpdateBaseline.Update] checks the
// retained payload and custom tag files against their original checksums.
// For custom tags without a checksum, only the file names are protected.
// Update compares an unlisted fetch.txt with the snapshot only when converting
// its paths to a different BagIt version.
func (b *Bag) SnapshotForUpdate(ctx context.Context) (*UpdateBaseline, error) {
	result, err := b.check(ctx, readForUpdate, nil)
	if err != nil {
		return nil, err
	}
	baseline := result.snapshot
	// Verification only visits listed tag files. Include unlisted files in
	// the baseline as well, without walking the payload a second time.
	tags, _, err := updateInventory(ctx, b.fsys, func(name string) bool {
		return name == "data" || baseline.generated(name)
	})
	if err != nil {
		return nil, err
	}
	maps.Copy(baseline.files, tags)
	for _, name := range sortedKeys(baseline.raw) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		prior := baseline.entries[name]
		if len(prior) == 0 {
			continue
		}
		if err := checkDigests(name, hashBytes(baseline.raw[name], checksumNames(prior)), prior); err != nil {
			return nil, err
		}
	}
	return baseline, nil
}

func (b *UpdateBaseline) generated(name string) bool {
	if name == "bagit.txt" || name == b.format.metadataName() {
		return true
	}
	_, payload := manifestAlgorithm(name, "manifest-")
	_, tag := manifestAlgorithm(name, "tagmanifest-")
	return payload || tag
}

// Update rebuilds the affected tag files in place. The caller must have
// exclusive access to the bag directory while Update runs. Update checks the
// declared changes against the inventory and verifies unchanged files where
// the original manifests provide checksums. Supply metadata edits through
// [UpdateOptions] because Update rebuilds metadata from the snapshot.
// If the snapshot lacked a target metadata file or manifest, an existing
// file must match the bytes Update would write so callers can retry an
// interrupted update.
// Take a fresh snapshot before making further changes to an updated bag.
//
// An error can leave the working copy modified, even if the final completeness
// check fails. Discard the copy or correct the cause and retry with the same
// baseline, changes and options.
// If an interruption leaves a .bagit-update-* directory, confirm it contains
// only temporary update files before removing it and retrying.
func (b *UpdateBaseline) Update(ctx context.Context, directory string, changes Changes, opts UpdateOptions) error {
	if b == nil || b.raw["bagit.txt"] == nil {
		return fmt.Errorf("%w: missing update baseline", fs.ErrInvalid)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	plan, err := b.planUpdate(ctx, root.FS(), changes, opts)
	if err != nil {
		return err
	}
	output, err := plan.build(ctx, root.FS())
	if err != nil {
		return err
	}
	return b.installUpdate(ctx, root, directory, output, plan.format)
}

// An update plan belongs to one working copy. Concurrent updates can use
// different formats and algorithms without changing their shared baseline.
type updatePlan struct {
	baseline       *UpdateBaseline
	format         bagFormat
	payload, tags  algorithmPlan
	files          map[string]struct{}
	changed        map[string]bool
	oxum           PayloadOxum
	fields         []MetadataField
	converted      bool
	rewriteFetch   bool
	rewritePayload bool
}

// Added algorithms must cover even the files missing from earlier manifests,
// including unlisted tags and payloads under combined coverage.
type algorithmPlan struct {
	all, added []string
}

func (b *UpdateBaseline) planUpdate(ctx context.Context, working fs.FS, changes Changes, opts UpdateOptions) (*updatePlan, error) {
	format := b.format
	if opts.Version != "" && opts.Version != format.Version {
		if opts.Version != "0.97" && opts.Version != "1.0" {
			return nil, problem("bagit.txt", 1, ErrUnsupportedVersion, "cannot convert to BagIt version %q", opts.Version)
		}
		format.Version = opts.Version
		format.payloadCoverage = PayloadCoverageByVersion
		format.pathEscaping = PathEscapingByVersion
	}
	converted := format.Version != b.format.Version
	metadataName := format.metadataName()
	if converted && metadataName != b.format.metadataName() {
		if _, collision := b.files[metadataName]; collision {
			return nil, problem(metadataName, 0, fs.ErrExist, "version conversion would replace an existing tag file")
		}
	}
	expected, changed, payloadChanged, err := b.applyChanges(changes)
	if err != nil {
		return nil, err
	}
	files, oxum, err := updateInventory(ctx, working, func(name string) bool {
		return name == metadataName || b.generated(name)
	})
	if err != nil {
		return nil, err
	}
	if err := checkInventory(expected, files); err != nil {
		return nil, err
	}
	if format.Version < "0.97" && len(opts.AddTagAlgorithms) != 0 {
		return nil, problem("bagit.txt", 1, ErrUnsupportedVersion, "adding tag manifests requires BagIt 0.97 or later")
	}
	tags, err := planAlgorithms(b.tags, "tagmanifest-", opts.AddTagAlgorithms)
	if err != nil {
		return nil, err
	}
	payload, err := planAlgorithms(b.payload, "manifest-", opts.AddAlgorithms)
	if err != nil {
		return nil, err
	}
	_, hasFetch := b.raw["fetch.txt"]
	plan := &updatePlan{
		baseline: b, format: format, payload: payload, tags: tags,
		files: files, changed: changed, oxum: oxum,
		fields:         updateMetadata(b.fields, opts.Metadata, opts.RemoveMetadata),
		converted:      converted,
		rewriteFetch:   converted && hasFetch && !changed["fetch.txt"],
		rewritePayload: payloadChanged || converted,
	}
	if err := plan.checkWorkingManifests(working); err != nil {
		return nil, err
	}
	if plan.rewriteFetch {
		delete(files, "fetch.txt") // The staged bytes supply its tag checksums.
	}
	return plan, nil
}

func checkInventory(expected, files map[string]struct{}) error {
	// Sort only on failure to name the first discrepancy deterministically.
	if maps.Equal(expected, files) {
		return nil
	}
	for _, name := range sortedKeys(expected) {
		if _, ok := files[name]; !ok {
			return problem(name, 0, ErrInvalidBag, "file missing from the working bag")
		}
	}
	for _, name := range sortedKeys(files) {
		if _, ok := expected[name]; !ok {
			return problem(name, 0, ErrInvalidBag, "file was added without a declared change")
		}
	}
	return nil
}

func (p *updatePlan) build(ctx context.Context, working fs.FS) (map[string][]byte, error) {
	format := p.format
	metadata, err := format.encodeMetadata(p.fields, p.oxum)
	if err != nil {
		return nil, err
	}
	metadata, err = format.encodeText(metadata)
	if err != nil {
		return nil, problem(format.metadataName(), 0, ErrInvalidBag, "cannot write metadata in %s: %v", format.Encoding, err)
	}
	output := map[string][]byte{"bagit.txt": p.baseline.raw["bagit.txt"], format.metadataName(): metadata}
	if p.converted {
		output["bagit.txt"] = format.encodeDeclaration()
	}
	if p.rewriteFetch {
		output["fetch.txt"], err = p.baseline.convertFetch(ctx, working, format)
		if err != nil {
			return nil, err
		}
	}
	payload, tags, err := p.updateDigests(ctx, working)
	if err != nil {
		return nil, err
	}
	if err := p.buildManifests(payload, tags, output); err != nil {
		return nil, err
	}
	return output, nil
}

func (b *UpdateBaseline) convertFetch(ctx context.Context, working fs.FS, format bagFormat) ([]byte, error) {
	const name = "fetch.txt"
	var content []byte
	for _, entry := range b.fetch {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		path, err := format.encodePath(entry.Path)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		size := entry.Size
		if size == "" {
			size = "-"
		}
		content = fmt.Appendf(content, "%s %s %s\n", entry.URI, size, path)
	}
	converted, err := format.encodeText(content)
	if err != nil {
		return nil, problem(name, 0, ErrInvalidBag, "cannot write fetch entries in %s: %v", format.Encoding, err)
	}
	current, err := readTagBytes(ctx, working, name, format.maxTagFileBytes)
	if err != nil {
		return nil, err
	}
	// A retry can find the converted file from the previous attempt.
	if !bytes.Equal(current, b.raw[name]) && !bytes.Equal(current, converted) {
		prior := b.entries[name]
		if err := checkDigests(name, hashBytes(current, checksumNames(prior)), prior); err != nil {
			return nil, err
		}
		return nil, problem(name, 0, ErrInvalidBag, "file was replaced without a declared change")
	}
	return converted, nil
}

func planAlgorithms(manifests []string, prefix string, requested []string) (algorithmPlan, error) {
	existing := manifestAlgorithms(manifests, prefix)
	var added []string
	for _, name := range requested {
		if !slices.Contains(existing, name) && !slices.Contains(added, name) {
			added = append(added, name)
		}
	}
	slices.Sort(added)
	all := append(existing, added...)
	for _, algorithm := range all {
		if checksumAlgorithm(algorithm) == 0 {
			return algorithmPlan{}, problem(prefix+algorithm+".txt", 0, ErrUnsupportedAlgorithm, "unsupported checksum algorithm %q", algorithm)
		}
	}
	return algorithmPlan{all: all, added: added}, nil
}

func (p *updatePlan) checkWorkingManifests(working fs.FS) error {
	entries, err := fs.ReadDir(working, ".")
	if err != nil {
		return err
	}
	payload, tags := bagRoot(entries).manifests()
	for _, name := range payload {
		algorithm, _ := manifestAlgorithm(name, "manifest-")
		if !slices.Contains(p.payload.all, algorithm) {
			return problem(name, 0, ErrInvalidBag, "unexpected payload manifest in working bag")
		}
	}
	for _, name := range tags {
		algorithm, _ := manifestAlgorithm(name, "tagmanifest-")
		if !slices.Contains(p.tags.all, algorithm) {
			return problem(name, 0, ErrInvalidBag, "unexpected tag manifest in working bag")
		}
	}
	return nil
}

func (b *UpdateBaseline) applyChanges(changes Changes) (map[string]struct{}, map[string]bool, bool, error) {
	expected := maps.Clone(b.files)
	changed := make(map[string]bool)
	payloadChanged := false
	for _, list := range []struct {
		paths []string
		op    string
	}{{changes.Added, "add"}, {changes.Replaced, "replace"}, {changes.Removed, "remove"}} {
		for _, name := range list.paths {
			if !fs.ValidPath(name) || name == "." || name == "data" || strings.ContainsRune(name, 0) || b.generated(name) {
				return nil, nil, false, problem(name, 0, ErrInvalidSourcePath, "invalid %s path", list.op)
			}
			_, exists := expected[name]
			if changed[name] || exists == (list.op == "add") {
				return nil, nil, false, problem(name, 0, ErrInvalidBag, "conflicting or unexpected %s", list.op)
			}
			changed[name] = true
			payloadChanged = payloadChanged || strings.HasPrefix(name, "data/")
			if list.op == "remove" {
				delete(expected, name)
			} else {
				expected[name] = struct{}{}
			}
		}
	}
	return expected, changed, payloadChanged, nil
}

func updateInventory(ctx context.Context, source fs.FS, generated func(string) bool) (map[string]struct{}, PayloadOxum, error) {
	files := make(map[string]struct{})
	var oxum PayloadOxum
	err := fs.WalkDir(source, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !fs.ValidPath(path) || strings.ContainsRune(path, 0) {
			return problem(path, 0, ErrInvalidSourcePath, "invalid source path")
		}
		if generated(path) {
			if entry.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if entry.IsDir() {
			return nil
		}
		if !entry.Type().IsRegular() {
			return problem(path, 0, ErrInvalidSourcePath, "expected a regular file")
		}
		files[path] = struct{}{}
		if strings.HasPrefix(path, "data/") {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			return oxum.addFile(path, info.Size())
		}
		return nil
	})
	return files, oxum, err
}

func (p *updatePlan) updateDigests(ctx context.Context, working fs.FS) (payload, tags fileDigests, err error) {
	reusePayloadManifests := !p.rewritePayload && len(p.payload.added) == 0
	capacity := len(p.files)
	copier := newChecksumCopier()
	if reusePayloadManifests {
		capacity = 0
	}
	payload = make(fileDigests, capacity)
	tags = make(fileDigests)
	for _, name := range sortedKeys(p.files) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		prior := p.baseline.entries[name]
		isPayload := strings.HasPrefix(name, "data/")
		if reusePayloadManifests && isPayload {
			if len(prior) != 0 {
				if err := copier.copy(ctx, io.Discard, working, name, prior); err != nil {
					return nil, nil, err
				}
			}
			continue
		}
		target, digests := p.tags, tags
		if isPayload {
			target, digests = p.payload, payload
		}
		changed := p.changed[name]
		var algorithms []string
		if changed || isPayload && p.converted {
			algorithms = target.all
		} else {
			algorithms = append(checksumNames(prior), target.added...)
		}
		if len(algorithms) == 0 {
			continue
		}
		sum, _, err := copier.hashFile(ctx, io.Discard, working, name, algorithms)
		if err != nil {
			return nil, nil, err
		}
		if !changed {
			if err := checkDigests(name, sum, prior); err != nil {
				return nil, nil, err
			}
		}
		digests[name] = sum
	}
	return payload, tags, nil
}

func checksumNames(entries []checksum) []string {
	var names []string
	for _, entry := range entries {
		names = append(names, entry.algorithm())
	}
	return names
}

func checkDigests(path string, computed map[string]string, expected []checksum) error {
	for _, entry := range expected {
		algorithm := entry.algorithm()
		if computed[algorithm] != entry.digest {
			return &ChecksumError{Manifest: entry.manifest, Algorithm: algorithm, Path: path, Expected: entry.digest, Actual: computed[algorithm]}
		}
	}
	return nil
}

func (p *updatePlan) buildManifests(payload, tags fileDigests, output map[string][]byte) error {
	format := p.format
	for _, algorithm := range p.payload.all {
		name := "manifest-" + algorithm + ".txt"
		if raw, ok := p.baseline.raw[name]; ok && !p.rewritePayload {
			output[name] = raw
			continue
		}
		data, err := encodeManifest(format, payload, algorithm)
		if err != nil {
			return err
		}
		output[name], err = format.encodeText(data)
		if err != nil {
			return problem(name, 0, ErrInvalidBag, "cannot write manifest in %s: %v", format.Encoding, err)
		}
	}
	for name, data := range output {
		tags[name] = hashBytes(data, p.tags.all)
	}
	for _, algorithm := range p.tags.all {
		name := "tagmanifest-" + algorithm + ".txt"
		data, err := encodeManifest(format, tags, algorithm)
		if err != nil {
			return err
		}
		output[name], err = format.encodeText(data)
		if err != nil {
			return problem(name, 0, ErrInvalidBag, "cannot write manifest in %s: %v", format.Encoding, err)
		}
	}
	return nil
}

func updateMetadata(original, replacement []MetadataField, remove []string) []MetadataField {
	labelKey := cases.Fold().String
	last := make(map[string]int)
	for i, field := range original {
		last[labelKey(field.Label)] = i
	}
	for _, label := range remove {
		delete(last, labelKey(label))
	}
	insert := make(map[string][]MetadataField)
	var extra []MetadataField
	for _, field := range replacement {
		label := labelKey(field.Label)
		if _, ok := last[label]; ok {
			insert[label] = append(insert[label], field)
		} else {
			extra = append(extra, field)
		}
	}
	var result []MetadataField
	for i, field := range original {
		label := labelKey(field.Label)
		end, keep := last[label]
		if !keep {
			continue
		}
		if fields, replace := insert[label]; !replace {
			result = append(result, field)
		} else if i == end {
			result = append(result, fields...)
		} else if len(fields) != 0 {
			result = append(result, fields[0])
			insert[label] = fields[1:]
		}
	}
	return append(result, extra...)
}

func (f bagFormat) encodeText(data []byte) ([]byte, error) {
	var codec encoding.Encoding
	switch f.encoding {
	case "utf-8":
		return data, nil
	case "ascii", "us-ascii":
		if isASCII(string(data)) {
			return data, nil
		}
		return nil, ErrUnsupportedEncoding
	case "iso-8859-1":
		codec = charmap.ISO8859_1
	case "utf-16":
		codec = unicode.UTF16(unicode.BigEndian, unicode.UseBOM)
	case "utf-16be":
		codec = unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM)
	case "utf-16le":
		codec = unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM)
	default:
		return nil, ErrUnsupportedEncoding
	}
	return codec.NewEncoder().Bytes(data)
}

func (b *UpdateBaseline) installUpdate(ctx context.Context, root *os.Root, directory string, output map[string][]byte, format bagFormat) (err error) {
	names := sortedKeys(output)
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	// A rename can replace a differently spelled, unrelated tag. Check
	// every lookup before replacing anything, including the old metadata
	// name when converting a bag.
	targets := names
	metadataName := format.metadataName()
	retire := ""
	if old := b.format.metadataName(); old != metadataName {
		retire = old
		targets = append(targets, retire)
	}
	for _, name := range targets {
		if format.maxTagFileBytes > 0 && int64(len(output[name])) > format.maxTagFileBytes {
			return tagSizeError(name)
		}
		entry := bagRoot(entries).entry(name)
		if entry == nil {
			if err := requireAbsent(root, name); err != nil {
				return err
			}
			continue
		}
		if _, original := b.raw[name]; original {
			continue
		}
		// A previous attempt may already have installed this file.
		conflict := problem(name, 0, fs.ErrExist, "unexpected tag file in working bag")
		if name == retire || !entry.Type().IsRegular() {
			return conflict
		}
		want := output[name]
		// An empty manifest is valid. A zero limit would allow an unbounded read.
		got, err := readTagBytes(ctx, root.FS(), name, max(1, int64(len(want))))
		if err != nil && !errors.Is(err, ErrTagFileTooLarge) {
			return err
		}
		if err != nil || !bytes.Equal(got, want) {
			return conflict
		}
	}
	stage, err := os.MkdirTemp(directory, ".bagit-update-")
	if err != nil {
		return err
	}
	stage = filepath.Base(stage)
	defer func() { err = errors.Join(err, root.RemoveAll(stage)) }()
	for _, name := range names {
		if err := writeNewFile(ctx, root, filepath.Join(stage, name), output[name]); err != nil {
			return err
		}
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := root.Rename(filepath.Join(stage, name), name); err != nil {
			return err
		}
	}
	if retire != "" {
		if err := root.Remove(retire); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	for _, name := range names {
		data, err := readTagBytes(ctx, root.FS(), name, format.maxTagFileBytes)
		if err != nil {
			return err
		}
		if !bytes.Equal(data, output[name]) {
			return problem(name, 0, ErrInvalidBag, "installed metadata differs from the prepared bytes")
		}
	}
	bag := &Bag{fsys: root.FS(), opts: OpenOptions{
		PayloadCoverage: format.payloadCoverage,
		PathEscaping:    format.pathEscaping,
		MaxTagFileBytes: format.maxTagFileBytes,
	}}
	return bag.CheckCompleteness(ctx)
}
