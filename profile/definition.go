package profile

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"
)

const identifierLabel = "BagIt-Profile-Identifier"

// ErrUnsupportedSpecificationVersion identifies a profile that declares a
// BagIt Profiles Specification version outside the supported range.
var ErrUnsupportedSpecificationVersion = errors.New("unsupported BagIt Profiles Specification version")

// DocumentVersion returns the version of the profile document itself.
func (p *Profile) DocumentVersion() string { return p.rules.Info["Version"] }

// SpecificationVersion returns the declared BagIt Profiles Specification
// version. A document that omits it uses 1.1.0.
func (p *Profile) SpecificationVersion() string {
	if version, ok := p.rules.Info["BagIt-Profile-Version"]; ok {
		return version
	}
	return "1.1.0"
}

func (p *Profile) checkSpecificationVersion() error {
	if p == nil || p.Identifier() == "" {
		return ErrInvalid
	}
	version := p.SpecificationVersion()
	switch version {
	case "1.1.0", "1.2.0", "1.3.0", "1.4.0":
		return nil
	case "":
		return fmt.Errorf("%w: BagIt-Profile-Version is empty", ErrInvalid)
	default:
		return fmt.Errorf("%w: %q", ErrUnsupportedSpecificationVersion, version)
	}
}

var (
	bagitVersionNumber = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	algorithmName      = regexp.MustCompile(`^[a-z0-9]+$`)
)

// CheckDefinition checks the required properties, version-specific fields
// and consistency of known rules. Use [ReadWithOptions] with [ReadOptions.Strict]
// to also reject unknown fields when reading the document.
func (p *Profile) CheckDefinition() error {
	if err := p.checkSpecificationVersion(); err != nil {
		return err
	}
	rules := p.rules
	var issues []error
	for _, key := range []string{"Source-Organization", "External-Description", "Version"} {
		if strings.TrimSpace(rules.Info[key]) == "" {
			issues = append(issues, fmt.Errorf("%w: BagIt-Profile-Info requires %s", ErrInvalid, key))
		}
	}
	if len(rules.Versions) == 0 {
		issues = append(issues, fmt.Errorf("%w: Accept-BagIt-Version requires at least one version", ErrInvalid))
	}
	for _, version := range rules.Versions {
		if !bagitVersionNumber.MatchString(version) {
			issues = append(issues, fmt.Errorf("%w: invalid BagIt version %q in Accept-BagIt-Version", ErrInvalid, version))
		}
	}
	if rules.Serialization != "forbidden" && len(rules.AcceptedMedia) == 0 {
		issues = append(issues, fmt.Errorf("%w: %s serialization requires Accept-Serialization", ErrInvalid, rules.Serialization))
	}
	if rules.RequireFetch != nil && rules.AllowFetch != nil && !*rules.AllowFetch {
		issues = append(issues, fmt.Errorf("%w: Fetch.txt-Required can only be specified when Allow-Fetch.txt is true", ErrInvalid))
	}
	if rules.AllowFetch != nil && !*rules.AllowFetch && slices.Contains(rules.RequiredTags, "fetch.txt") {
		issues = append(issues, fmt.Errorf("%w: Tag-Files-Required requires a forbidden fetch.txt", ErrInvalid))
	}
	for label, rule := range rules.Metadata {
		if labelKey(label) == identifierKey && len(rule.Values) > 0 && !slices.Contains(rule.Values, p.Identifier()) {
			issues = append(issues, fmt.Errorf("%w: Bag-Info excludes the profile's own identifier", ErrInvalid))
		}
	}
	for _, name := range rules.RequiredTags {
		algorithm, tag, ok := manifestFile(name)
		if !ok {
			continue
		}
		allowed, rule := rules.PayloadAllowed, "Manifests-Allowed"
		if tag {
			allowed, rule = rules.TagAllowed, "Tag-Manifests-Allowed"
		}
		if allowed != nil && !slices.Contains(allowed, algorithm) {
			issues = append(issues, fmt.Errorf("%w: %s excludes required tag file %q", ErrInvalid, rule, name))
		}
	}
	issues = append(issues, checkRequiredPaths("Tag-Files-Required", rules.RequiredTags, false),
		checkRequiredPaths("Payload-Files-Required", rules.RequiredPayload, rules.DataEmpty != nil && *rules.DataEmpty))
	if rules.PayloadAllowed != nil && len(rules.PayloadAllowed) == 0 {
		issues = append(issues, fmt.Errorf("%w: Manifests-Allowed excludes every payload manifest", ErrInvalid))
	}
	for _, list := range []struct {
		name   string
		values []string
	}{
		{"Manifests-Required", rules.PayloadRequired},
		{"Manifests-Allowed", rules.PayloadAllowed},
		{"Tag-Manifests-Required", rules.TagRequired},
		{"Tag-Manifests-Allowed", rules.TagAllowed},
	} {
		for _, value := range list.values {
			if !algorithmName.MatchString(value) {
				issues = append(issues, fmt.Errorf("%w: invalid algorithm %q in %s", ErrInvalid, value, list.name))
			}
		}
	}
	version := p.SpecificationVersion()
	for _, rule := range []struct {
		name, introduced string
		present          bool
	}{
		{"Tag-Files-Allowed", "1.2.0", rules.AllowedTags != nil},
		{"Manifests-Allowed", "1.3.0", rules.PayloadAllowed != nil},
		{"Tag-Manifests-Allowed", "1.3.0", rules.TagAllowed != nil},
		{"Fetch.txt-Required", "1.4.0", rules.RequireFetch != nil},
		{"Data-Empty", "1.4.0", rules.DataEmpty != nil},
		{"Payload-Files-Required", "1.4.0", rules.RequiredPayload != nil},
		{"Payload-Files-Allowed", "1.4.0", rules.AllowedPayload != nil},
	} {
		if rule.present && version < rule.introduced {
			issues = append(issues, fmt.Errorf("%w: %s requires BagIt Profiles Specification %s or later", ErrInvalid, rule.name, rule.introduced))
		}
	}
	return errors.Join(issues...)
}

// A required file cannot also be a directory or an ancestor of another
// required path. Data-Empty allows at most one zero-byte placeholder.
func checkRequiredPaths(rule string, names []string, dataEmpty bool) error {
	if len(names) < 2 {
		return nil
	}
	// Look up each directory prefix once, even for deeply nested paths.
	ordered := slices.Clone(names)
	slices.Sort(ordered)
	var placeholder string
	for _, name := range names {
		if strings.HasSuffix(name, "/") {
			continue
		}
		prefix := name + "/"
		i, _ := slices.BinarySearch(ordered, prefix)
		if i < len(ordered) && strings.HasPrefix(ordered[i], prefix) {
			return fmt.Errorf("%w: %s requires %q as both a file and a directory", ErrInvalid, rule, name)
		}
		if dataEmpty {
			key := norm.NFC.String(name)
			if placeholder != "" && key != placeholder {
				return fmt.Errorf("%w: Data-Empty conflicts with multiple required payload files", ErrInvalid)
			}
			placeholder = key
		}
	}
	return nil
}
