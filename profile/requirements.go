package profile

import "slices"

// MetadataRequirement describes the values a profile accepts for a bag-info.txt label.
type MetadataRequirement struct {
	Required    bool
	Repeatable  bool
	Values      []string
	Description string
}

// Requirements describes the bag rules declared by a profile. For allowed
// algorithms and file paths, a nil list allows all and an empty, non-nil list
// allows none. A nil or empty BagItVersions list accepts any version.
type Requirements struct {
	Metadata                  map[string]MetadataRequirement
	RequiredPayloadAlgorithms []string
	AllowedPayloadAlgorithms  []string
	RequiredTagAlgorithms     []string
	AllowedTagAlgorithms      []string
	RequiredTagFiles          []string
	AllowedTagFiles           []string
	RequiredPayloadPaths      []string
	AllowedPayloadPaths       []string
	BagItVersions             []string
	// Serialization is "optional", "required", or "forbidden".
	Serialization string
	// SerializationMediaTypes lists the accepted archive types. A nil list
	// allows any media type when the serialization policy permits an archive.
	SerializationMediaTypes []string
	AllowFetch              bool
	RequireFetch            bool
	DataEmpty               bool
}

// Requirements returns an independent copy of the profile's rules. Required
// algorithms appear once, in first occurrence order. When none are required,
// choose a supported payload algorithm permitted by the allowlist.
//
// Check the writer's defaults when translating rules into [bagit.CreateOptions].
// Nil Algorithms selects SHA-512. Nil TagAlgorithms reuses the payload
// algorithms. To omit tag manifests, pass an empty, non-nil slice.
func (p *Profile) Requirements() Requirements {
	rules := p.rules
	metadata := make(map[string]MetadataRequirement, len(rules.Metadata))
	for label, rule := range rules.Metadata {
		metadata[label] = MetadataRequirement{
			Required:    rule.Required,
			Repeatable:  rule.Repeatable == nil || *rule.Repeatable,
			Values:      slices.Clone(rule.Values),
			Description: rule.Description,
		}
	}
	return Requirements{
		Metadata:                  metadata,
		RequiredPayloadAlgorithms: slices.Clone(rules.PayloadRequired),
		AllowedPayloadAlgorithms:  slices.Clone(rules.PayloadAllowed),
		RequiredTagAlgorithms:     slices.Clone(rules.TagRequired),
		AllowedTagAlgorithms:      slices.Clone(rules.TagAllowed),
		RequiredTagFiles:          slices.Clone(rules.RequiredTags),
		AllowedTagFiles:           slices.Clone(rules.AllowedTags),
		RequiredPayloadPaths:      slices.Clone(rules.RequiredPayload),
		AllowedPayloadPaths:       slices.Clone(rules.AllowedPayload),
		BagItVersions:             slices.Clone(rules.Versions),
		Serialization:             rules.Serialization,
		SerializationMediaTypes:   slices.Clone(rules.AcceptedMedia),
		AllowFetch:                rules.AllowFetch == nil || *rules.AllowFetch,
		RequireFetch:              rules.RequireFetch != nil && *rules.RequireFetch,
		DataEmpty:                 rules.DataEmpty != nil && *rules.DataEmpty,
	}
}
