package profile

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"mime"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// ErrInvalid identifies a malformed profile or contradictory rules.
var ErrInvalid = errors.New("invalid BagIt profile")

// Profile contains BagIt Profile rules loaded from JSON.
type Profile struct {
	rules        profileRules
	tagPaths     *pathPatterns
	payloadPaths *pathPatterns
}

type profileRules struct {
	Info            map[string]string         `json:"BagIt-Profile-Info"`
	Metadata        map[string]metadataRule   `json:"Bag-Info"`
	PayloadRequired []string                  `json:"Manifests-Required"`
	PayloadAllowed  []string                  `json:"Manifests-Allowed"`
	TagRequired     []string                  `json:"Tag-Manifests-Required"`
	TagAllowed      []string                  `json:"Tag-Manifests-Allowed"`
	AllowFetch      *bool                     `json:"Allow-Fetch.txt"`
	RequireFetch    *bool                     `json:"Fetch.txt-Required"`
	DataEmpty       *bool                     `json:"Data-Empty"`
	Serialization   string                    `json:"Serialization"`
	AcceptedMedia   []string                  `json:"Accept-Serialization"`
	Versions        []string                  `json:"Accept-BagIt-Version"`
	RequiredTags    []string                  `json:"Tag-Files-Required"`
	AllowedTags     []string                  `json:"Tag-Files-Allowed"`
	RequiredPayload []string                  `json:"Payload-Files-Required"`
	AllowedPayload  []string                  `json:"Payload-Files-Allowed"`
	Extensions      map[string]jsontext.Value `json:",embed"`
}

type metadataRule struct {
	Required    bool                      `json:"required"`
	Repeatable  *bool                     `json:"repeatable"`
	Values      []string                  `json:"values"`
	Description string                    `json:"description"`
	Extensions  map[string]jsontext.Value `json:",embed"`
}

// Identifier is the profile URI declared in its profile information.
func (p *Profile) Identifier() string { return p.rules.Info[identifierLabel] }

// Decoding null into a bool, slice or pointer would silently select a
// default policy. Only opaque extension values may contain JSON null.
var profileValues = json.WithUnmarshalers(json.UnmarshalFromFunc(func(d *jsontext.Decoder, dst any) error {
	if _, extension := dst.(*jsontext.Value); !extension && d.PeekKind() == jsontext.KindNull {
		return errors.New("profile rules cannot be null")
	}
	return errors.ErrUnsupported
}))

// ReadOptions controls which profile documents the reader accepts.
type ReadOptions struct {
	// Strict rejects unknown rules, profile information fields and metadata
	// rule parameters. It also runs [Profile.CheckDefinition]. Applications
	// may still define their own metadata labels in Bag-Info.
	Strict bool
}

// Read decodes one profile from a caller-owned reader. It rejects duplicate
// JSON keys, invalid UTF-8, null rules and miscapitalized known rules. It
// accepts sparse profiles and ignores extensions. Accept-Serialization entries
// must be bare media types without parameters. Use [ReadWithOptions] with
// Strict set to check the definition and reject unknown fields.
func Read(r io.Reader) (*Profile, error) {
	return ReadWithOptions(r, ReadOptions{})
}

// ReadWithOptions is like [Read] with explicit document checks.
func ReadWithOptions(r io.Reader, opts ReadOptions) (*Profile, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: missing profile reader", fs.ErrInvalid)
	}
	var p Profile
	p.rules.Serialization = "optional"
	source := profileReader{Reader: r}
	err := json.UnmarshalRead(&source, &p.rules, profileValues)
	if source.err != nil {
		return nil, source.err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	rules := &p.rules
	if err := checkProfileFieldNames(rules.Extensions, reflect.TypeFor[profileRules](), opts.Strict); err != nil {
		return nil, err
	}
	rules.Extensions = nil
	infoFields := []string{
		identifierLabel, "BagIt-Profile-Version", "Source-Organization",
		"External-Description", "Version", "Contact-Name", "Contact-Email", "Contact-Phone",
	}
	for _, name := range slices.Sorted(maps.Keys(rules.Info)) {
		known := false
		for _, key := range infoFields {
			if name == key {
				known = true
				break
			}
			if strings.EqualFold(name, key) {
				return nil, fmt.Errorf("%w: profile information name %q must be spelled %q", ErrInvalid, name, key)
			}
		}
		if opts.Strict && !known {
			return nil, fmt.Errorf("%w: unknown BagIt-Profile-Info field %q", ErrInvalid, name)
		}
	}
	if !absoluteURI(p.Identifier()) {
		return nil, fmt.Errorf("%w: BagIt-Profile-Info requires an absolute BagIt-Profile-Identifier", ErrInvalid)
	}
	switch rules.Serialization {
	case "required":
		if len(rules.AcceptedMedia) == 0 {
			return nil, fmt.Errorf("%w: required serialization needs Accept-Serialization", ErrInvalid)
		}
	case "optional", "forbidden":
	default:
		return nil, fmt.Errorf("%w: unknown Serialization %q", ErrInvalid, rules.Serialization)
	}
	for i, value := range rules.AcceptedMedia {
		// ParseMediaType can silently discard unsupported extended parameters.
		if strings.ContainsRune(value, ';') {
			return nil, fmt.Errorf("%w: Accept-Serialization requires a media type without parameters, got %q", ErrInvalid, value)
		}
		mediaType, _, err := mime.ParseMediaType(value)
		if err != nil || !strings.Contains(mediaType, "/") {
			return nil, fmt.Errorf("%w: invalid serialization media type %q", ErrInvalid, value)
		}
		rules.AcceptedMedia[i] = mediaType
	}
	if rules.RequireFetch != nil && *rules.RequireFetch && rules.AllowFetch != nil && !*rules.AllowFetch {
		return nil, fmt.Errorf("%w: fetch.txt is both required and forbidden", ErrInvalid)
	}
	rules.PayloadRequired = uniqueAlgorithms(rules.PayloadRequired)
	rules.TagRequired = uniqueAlgorithms(rules.TagRequired)
	for _, manifests := range []struct {
		name     string
		required []string
		allowed  []string
	}{
		{"Manifests-Allowed", rules.PayloadRequired, rules.PayloadAllowed},
		{"Tag-Manifests-Allowed", rules.TagRequired, rules.TagAllowed},
	} {
		for _, required := range manifests.required {
			if manifests.allowed != nil && !slices.Contains(manifests.allowed, required) {
				return nil, fmt.Errorf("%w: %s excludes required algorithm %q", ErrInvalid, manifests.name, required)
			}
		}
	}
	p.tagPaths, err = compilePathPatterns(rules.AllowedTags)
	if err != nil {
		return nil, fmt.Errorf("Tag-Files-Allowed: %w", err)
	}
	p.payloadPaths, err = compilePathPatterns(rules.AllowedPayload)
	if err != nil {
		return nil, fmt.Errorf("Payload-Files-Allowed: %w", err)
	}
	for _, name := range rules.RequiredTags {
		if !validProfilePath(name) || name == "data" || strings.HasPrefix(name, "data/") || !p.tagPaths.match(name) {
			return nil, fmt.Errorf("%w: invalid or disallowed required tag file %q", ErrInvalid, name)
		}
	}
	for _, name := range rules.RequiredPayload {
		if !strings.HasPrefix(name, "data/") || !validProfilePath(strings.TrimSuffix(name, "/")) || !p.payloadPaths.match(name) {
			return nil, fmt.Errorf("%w: invalid or disallowed required payload path %q", ErrInvalid, name)
		}
	}
	labels := make(map[string]bool)
	for _, name := range slices.Sorted(maps.Keys(rules.Metadata)) {
		key := labelKey(name)
		if name == "" || strings.TrimSpace(name) != name || strings.ContainsAny(name, ":\r\n\x00") || labels[key] {
			return nil, fmt.Errorf("%w: invalid or repeated Bag-Info label %q", ErrInvalid, name)
		}
		labels[key] = true
		rule := rules.Metadata[name]
		if rule.Extensions != nil {
			if err := checkProfileFieldNames(rule.Extensions, reflect.TypeFor[metadataRule](), opts.Strict); err != nil {
				return nil, fmt.Errorf("Bag-Info %q: %w", name, err)
			}
			rule.Extensions = nil
			rules.Metadata[name] = rule
		}
	}
	if opts.Strict {
		if err := p.CheckDefinition(); err != nil {
			return nil, err
		}
	}
	return &p, nil
}

// Keep the first occurrence of each required algorithm in declaration order.
func uniqueAlgorithms(names []string) []string {
	if len(names) < 2 {
		return names
	}
	seen := make(map[string]bool, len(names))
	out := names[:0]
	for _, name := range names {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// Check fields that did not match a rule against the declared JSON names.
func checkProfileFieldNames(extensions map[string]jsontext.Value, schema reflect.Type, strict bool) error {
	for _, name := range slices.Sorted(maps.Keys(extensions)) {
		for field := range schema.Fields() {
			canonical, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if canonical != "" && strings.EqualFold(name, canonical) {
				return fmt.Errorf("%w: rule name %q must be spelled %q", ErrInvalid, name, canonical)
			}
		}
		if strict {
			return fmt.Errorf("%w: unknown rule %q", ErrInvalid, name)
		}
	}
	return nil
}

// profileReader retains I/O errors returned alongside a complete JSON value.
type profileReader struct {
	io.Reader
	err error
}

func (r *profileReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if r.err == nil && err != nil && err != io.EOF {
		r.err = err
	}
	return n, err
}

func absoluteURI(value string) bool {
	uri, err := url.Parse(value)
	if err != nil || !uri.IsAbs() || strings.ContainsAny(value, " \\\t\r\n") {
		return false
	}
	_, err = url.PathUnescape(value)
	return err == nil
}

func validProfilePath(name string) bool {
	return name != "." && fs.ValidPath(name) && !strings.ContainsRune(name, 0)
}

// A nil allowlist accepts everything. An explicit empty list accepts nothing.
// Only patterns containing '*' need a regular expression per lookup.
type pathPatterns struct {
	exact     map[string]struct{}
	wildcards []*regexp.Regexp
}

func compilePathPatterns(patterns []string) (*pathPatterns, error) {
	if patterns == nil {
		return nil, nil
	}
	rules := &pathPatterns{}
	for i, pattern := range patterns {
		if !validProfilePath(strings.ReplaceAll(pattern, "*", "x")) {
			return nil, fmt.Errorf("%w: invalid path pattern %q", ErrInvalid, pattern)
		}
		pattern = norm.NFC.String(pattern)
		if !strings.ContainsRune(pattern, '*') {
			if rules.exact == nil {
				rules.exact = make(map[string]struct{})
			}
			rules.exact[pattern] = struct{}{}
			continue
		}
		pieces := strings.Split(pattern, "*")
		for i, piece := range pieces {
			pieces[i] = regexp.QuoteMeta(piece)
		}
		rule, err := regexp.Compile("(?s:^" + strings.Join(pieces, ".*") + "$)")
		if err != nil {
			return nil, fmt.Errorf("%w: cannot compile path pattern %d: %w", ErrInvalid, i+1, err)
		}
		rules.wildcards = append(rules.wildcards, rule)
	}
	return rules, nil
}

func (rules *pathPatterns) match(name string) bool {
	if rules == nil {
		return true
	}
	name = norm.NFC.String(name)
	if _, ok := rules.exact[name]; ok {
		return true
	}
	for _, re := range rules.wildcards {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}
