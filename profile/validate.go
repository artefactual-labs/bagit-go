package profile

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"mime"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"

	"go.artefactual.dev/bagit"
)

// ValidationOptions controls bag validation.
type ValidationOptions struct {
	// SerializationMediaType is the media type of the original archive as
	// identified by the caller. Leave it empty for a directory bag.
	SerializationMediaType string
	// MaxIssues limits the details retained per profile. Zero retains all
	// issues. A negative limit is invalid. [ValidationError.Count] includes
	// omitted issues.
	MaxIssues int
}

// Validate checks a bag against this profile. A rule violation returns a
// [*ValidationError] matching [ErrViolation]. Use [Profile.CheckDefinition]
// to check the profile itself and [bagit.Bag.Verify] to check the bag's
// completeness and fixity.
func (p *Profile) Validate(ctx context.Context, bag *bagit.Bag, opts ValidationOptions) error {
	return ValidateAll(ctx, bag, opts, p)
}

// ValidateAll checks the profiles in order and returns the first error,
// including any [*ValidationError]. Use [ValidateAllWithReport] to collect
// violations across profiles. An empty profile list checks no rules.
func ValidateAll(ctx context.Context, bag *bagit.Bag, opts ValidationOptions, profiles ...*Profile) error {
	return validateAll(ctx, bag, opts, profiles, nil)
}

// ValidateAllWithReport checks all supplied profiles in order. Rule violations
// appear in the report. An error stops validation and returns a partial report
// with failures from previously completed profiles. Check [ValidationReport.OK]
// before accepting the bag. Only the supplied profiles are checked.
func ValidateAllWithReport(ctx context.Context, bag *bagit.Bag, opts ValidationOptions, profiles ...*Profile) (*ValidationReport, error) {
	report := &ValidationReport{}
	err := validateAll(ctx, bag, opts, profiles, report)
	report.Complete = err == nil
	return report, err
}

func validateAll(ctx context.Context, bag *bagit.Bag, opts ValidationOptions, profiles []*Profile, report *ValidationReport) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if bag == nil {
		return fmt.Errorf("%w: missing bag", fs.ErrInvalid)
	}
	if opts.MaxIssues < 0 {
		return fmt.Errorf("%w: MaxIssues must be nonnegative", fs.ErrInvalid)
	}
	v := validation{bag: bag, opts: opts}
	for _, p := range profiles {
		if err := p.checkSpecificationVersion(); err != nil {
			return err
		}
		issues := newIssueList(p.Identifier(), opts.MaxIssues)
		if err := v.check(ctx, p, issues); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if issues.Count == 0 {
			continue
		}
		if report == nil {
			return &issues.ValidationError
		}
		report.Failures = append(report.Failures, &issues.ValidationError)
	}
	return nil
}

// Share the declaration, metadata and tag inventory within one call. Defer
// reading the latter two until a profile accepts the version and delivery.
type validation struct {
	bag      *bagit.Bag
	opts     ValidationOptions
	version  string
	metadata map[string][]string
	tags     []string
}

func (v *validation) check(ctx context.Context, p *Profile, issues *issueList) error {
	if v.version == "" {
		decl, err := v.bag.Declaration() //nolint:contextcheck // Declaration has no context parameter.
		if err != nil {
			return err
		}
		v.version = decl.Version
	}
	p.checkVersion(v.version, issues)
	if err := p.checkSerialization(v.opts.SerializationMediaType, issues); err != nil {
		return err
	}
	if issues.Count != 0 {
		return nil
	}
	if v.metadata == nil {
		fields, err := v.bag.Metadata(ctx)
		if err != nil {
			return err
		}
		v.metadata = make(map[string][]string)
		for _, field := range fields {
			label := labelKey(field.Label)
			v.metadata[label] = append(v.metadata[label], field.Value)
		}
		v.tags, err = v.bag.TagFiles(ctx)
		if err != nil {
			return err
		}
	}
	p.checkMetadata(v.metadata, issues)
	if err := p.checkTagFiles(v.version, v.tags, issues); err != nil {
		return err
	}
	return p.checkPayloadFiles(ctx, v.bag, issues)
}

// CheckVersion checks the bag's declared BagIt version against the profile.
func (p *Profile) CheckVersion(version string) error {
	if err := p.checkSpecificationVersion(); err != nil {
		return err
	}
	issues := newIssueList(p.Identifier(), 0)
	p.checkVersion(version, issues)
	return issues.result()
}

func (p *Profile) checkVersion(version string, issues *issueList) {
	if len(p.rules.Versions) != 0 && !slices.Contains(p.rules.Versions, version) {
		issues.add("Accept-BagIt-Version", CodeNotAllowed, "bagit.txt", "declared version is not accepted")
	}
}

// CheckSerialization checks the media type of a delivered bag against the
// profile. Pass an empty media type for a directory bag. Only the base media
// type is compared, ignoring case and any parameters on the delivered type.
func (p *Profile) CheckSerialization(mediaType string) error {
	if err := p.checkSpecificationVersion(); err != nil {
		return err
	}
	issues := newIssueList(p.Identifier(), 0)
	if err := p.checkSerialization(mediaType, issues); err != nil {
		return err
	}
	return issues.result()
}

func (p *Profile) checkSerialization(mediaType string, issues *issueList) error {
	rules := p.rules
	if mediaType == "" {
		if rules.Serialization == "required" {
			issues.add("Serialization", CodeMissing, "", "archive evidence is required")
		}
		return nil
	}
	normalized, _, err := mime.ParseMediaType(mediaType)
	if err != nil || !strings.Contains(normalized, "/") {
		return fmt.Errorf("%w: invalid serialization media type %q", fs.ErrInvalid, mediaType)
	}
	if rules.Serialization == "forbidden" {
		issues.add("Serialization", CodeNotAllowed, "", "serialized bags are forbidden")
	} else if rules.AcceptedMedia != nil && !slices.Contains(rules.AcceptedMedia, normalized) {
		issues.add("Accept-Serialization", CodeNotAllowed, "", "media type is not accepted")
	}
	return nil
}

func (p *Profile) checkMetadata(byLabel map[string][]string, issues *issueList) {
	if !slices.Contains(byLabel[identifierKey], p.Identifier()) {
		issues.add(identifierLabel, CodeMissing, identifierLabel, "bag does not declare this profile")
	}
	for _, name := range slices.Sorted(maps.Keys(p.rules.Metadata)) {
		rule := p.rules.Metadata[name]
		values := byLabel[labelKey(name)]
		if rule.Required && len(values) == 0 {
			issues.add("Bag-Info", CodeMissing, name, "required metadata field is missing")
		}
		if rule.Repeatable != nil && !*rule.Repeatable && len(values) > 1 {
			issues.add("Bag-Info", CodeNotRepeatable, name, "metadata field may occur only once")
		}
		if len(rule.Values) == 0 {
			continue
		}
		for _, value := range values {
			if !slices.Contains(rule.Values, value) {
				issues.add("Bag-Info", CodeValueNotAllowed, name, "metadata value is not accepted")
			}
		}
	}
}

func checkProfileAlgorithms(issues *issueList, rule string, present, required, allowed []string) {
	for _, algorithm := range required {
		if !slices.Contains(present, algorithm) {
			issues.add(rule+"-Required", CodeMissing, algorithm, "required manifest is missing")
		}
	}
	if allowed == nil {
		return
	}
	for _, algorithm := range present {
		if !slices.Contains(allowed, algorithm) {
			issues.add(rule+"-Allowed", CodeNotAllowed, algorithm, "manifest algorithm is not accepted")
		}
	}
}

// A profile checks for root-level manifest names without parsing the files.
func manifestFile(name string) (algorithm string, tag, ok bool) {
	stem, ok := strings.CutSuffix(name, ".txt")
	if !ok || strings.ContainsRune(stem, '/') {
		return "", false, false
	}
	if algorithm, ok := strings.CutPrefix(stem, "manifest-"); ok {
		return algorithm, false, true
	}
	if algorithm, ok := strings.CutPrefix(stem, "tagmanifest-"); ok {
		return algorithm, true, true
	}
	return "", false, false
}

func (p *Profile) checkTagFiles(version string, tags []string, issues *issueList) error {
	rules := p.rules
	required := newRequiredPaths(rules.RequiredTags)
	metadata := "bag-info.txt"
	switch version {
	case "0.93", "0.94", "0.95":
		metadata = "package-info.txt"
	}
	// A profile checks which manifests exist, even if they cannot yet be
	// verified. Only additional tag files are subject to Tag-Files-Allowed.
	var payload, tag []string
	for _, name := range tags {
		required.record(name)
		if algorithm, isTag, ok := manifestFile(name); ok {
			if isTag {
				tag = append(tag, algorithm)
			} else {
				payload = append(payload, algorithm)
			}
		}
	}
	checkProfileAlgorithms(issues, "Manifests", payload, rules.PayloadRequired, rules.PayloadAllowed)
	checkProfileAlgorithms(issues, "Tag-Manifests", tag, rules.TagRequired, rules.TagAllowed)
	if p.tagPaths != nil {
		for _, name := range tags {
			if name == "bagit.txt" || name == "fetch.txt" || name == metadata {
				continue
			}
			if _, _, standard := manifestFile(name); !standard && !p.tagPaths.match(name) {
				issues.add("Tag-Files-Allowed", CodeNotAllowed, name, "tag file is not accepted")
			}
		}
	}
	for _, name := range rules.RequiredTags {
		found, err := required.match(name)
		if err != nil {
			return err
		}
		if found == "" {
			issues.add("Tag-Files-Required", CodeMissing, name, "required tag file is missing")
		}
	}
	if slices.Contains(tags, "fetch.txt") {
		if rules.AllowFetch != nil && !*rules.AllowFetch {
			issues.add("Allow-Fetch.txt", CodeNotAllowed, "fetch.txt", "fetch file is forbidden")
		}
	} else if rules.RequireFetch != nil && *rules.RequireFetch {
		issues.add("Fetch.txt-Required", CodeMissing, "fetch.txt", "required fetch file is missing")
	}
	return nil
}

func (p *Profile) checkPayloadFiles(ctx context.Context, b *bagit.Bag, issues *issueList) error {
	rules := p.rules
	dataEmpty := rules.DataEmpty != nil && *rules.DataEmpty
	if !dataEmpty && len(rules.RequiredPayload) == 0 && p.payloadPaths == nil {
		return nil
	}
	payload, err := b.Payload()
	if err != nil {
		return err
	}
	required := newRequiredPaths(rules.RequiredPayload)
	// WalkDir visits a directory immediately before its first child. Once
	// we see the next path, we only need to retain empty directories that
	// might match a requirement. Include the slash in prefix comparisons.
	var pendingDir string
	emptyRequired := make(map[string]bool)
	checkEmpty := func(next string) {
		dir := pendingDir
		pendingDir = ""
		if dir == "" || strings.HasPrefix(next, dir) {
			return
		}
		if _, ok := required[norm.NFC.String(dir)]; ok {
			emptyRequired[strings.TrimSuffix(dir, "/")] = true
		}
		if dir != "data/" && !p.payloadPaths.match(dir) {
			issues.add("Payload-Files-Allowed", CodeNotAllowed, dir, "empty payload directory is not accepted")
		}
	}
	var fileCount int
	var nonempty bool
	err = fs.WalkDir(payload, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if name == "." {
			name = "data"
		} else {
			name = "data/" + name
		}
		if !fs.ValidPath(name) || strings.ContainsRune(name, 0) {
			return &bagit.BagError{Path: name, Kind: bagit.ErrInvalidSourcePath, Message: "invalid payload path"}
		}
		checkEmpty(name)
		if entry.IsDir() {
			pendingDir = name + "/"
			required.record(pendingDir)
			return nil
		}
		if !entry.Type().IsRegular() {
			return &bagit.BagError{Path: name, Kind: bagit.ErrInvalidBag, Message: "expected a regular payload file"}
		}
		required.record(name)
		fileCount++
		if !p.payloadPaths.match(name) {
			issues.add("Payload-Files-Allowed", CodeNotAllowed, name, "payload file is not accepted")
		}
		if dataEmpty && fileCount == 1 {
			info, err := entry.Info()
			if err != nil {
				return err
			}
			nonempty = info.Size() != 0
		}
		return nil
	})
	if err != nil {
		return err
	}
	checkEmpty("")
	if dataEmpty && (nonempty || fileCount > 1) {
		issues.add("Data-Empty", CodeDataNotEmpty, "data", "payload has more than one empty file or contains a nonempty file")
	}
	for _, name := range rules.RequiredPayload {
		found, err := required.match(name)
		if err != nil {
			return err
		}
		if strings.HasSuffix(name, "/") {
			if found == "" {
				issues.add("Payload-Files-Required", CodeMissing, name, "required directory is missing")
			} else if emptyRequired[found] {
				issues.add("Payload-Files-Required", CodeEmptyDirectory, name, "required directory is empty")
			}
		} else if found == "" {
			issues.add("Payload-Files-Required", CodeMissing, name, "required payload file is missing")
		}
	}
	return nil
}

// A profile knows its required paths before the walk. Retain only candidates
// for those paths. The trailing slash distinguishes a directory requirement
// from a file, but the result is always a filesystem path.
type requiredPaths map[string][]string

func newRequiredPaths(names []string) requiredPaths {
	r := make(requiredPaths, len(names))
	for _, name := range names {
		r[norm.NFC.String(name)] = nil
	}
	return r
}

func (r requiredPaths) record(name string) {
	if len(r) == 0 {
		return
	}
	key := norm.NFC.String(name)
	if matches, ok := r[key]; ok {
		r[key] = append(matches, strings.TrimSuffix(name, "/"))
	}
}

func (r requiredPaths) match(name string) (string, error) {
	matches := r[norm.NFC.String(name)]
	name = strings.TrimSuffix(name, "/")
	switch {
	case len(matches) == 0:
		return "", nil
	case len(matches) == 1:
		return matches[0], nil
	case slices.Contains(matches, name):
		return name, nil
	default:
		slices.Sort(matches)
		return "", &bagit.BagError{
			Path:    name,
			Kind:    bagit.ErrAmbiguousPath,
			Message: fmt.Sprintf("ambiguous normalization matches %q", matches),
		}
	}
}
