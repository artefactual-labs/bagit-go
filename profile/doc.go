// Package profile reads BagIt profiles and checks bags against their rules.
//
// A [BagIt Profile] describes what a recipient expects in a bag. For example,
// a bag can pass [bagit.Bag.Verify] but lack a required metadata field.
//
// # Reading profiles
//
// Load the agreed profile from a trusted source. If you select profiles from
// the bag's metadata, [DeclaredIdentifiers] lists distinct identifiers in
// declaration order. Check that [Profile.Identifier] matches the expected
// URI exactly. The package makes no network requests.
//
// Use [ReadWithOptions] with [ReadOptions.Strict] to check the definition
// and reject unknown rules, profile information fields and metadata rule
// parameters. Profiles can still define their own metadata labels.
//
// For historical profiles, [Read] accepts sparse definitions and ignores
// extensions. Use [Profile.CheckDefinition] to check the known rules separately.
// Both readers require an absolute URI for BagIt-Profile-Identifier. They
// reject duplicate JSON keys, miscapitalized rules, invalid paths and required
// algorithms excluded by an allowlist. Known rules and their list elements
// cannot be null.
//
// Limit the size of untrusted documents before reading them. Multiple
// goroutines can share a parsed [Profile].
//
// # Accepting a bag
//
// Before unpacking an archive, check its media type with
// [Profile.CheckSerialization]. Pass the same type in
// [ValidationOptions.SerializationMediaType] after unpacking. Leave it empty
// for a bag delivered as a directory. [Profile.CheckVersion] checks the
// bag's declared version against Accept-BagIt-Version.
//
// Open the bag with [bagit.Open]. Once all payload files are present, call
// [Profile.Validate] for one profile or [ValidateAll] for several. The bag
// must declare each supplied profile in its metadata. Validation checks the
// recipient's rules against the files present. Call [bagit.Bag.Verify]
// separately to check completeness and checksums.
//
// # Reporting violations
//
// [Profile.Validate] and [ValidateAll] return a [*ValidationError] matching
// [ErrViolation] for the first profile that fails. Use [Issue.Rule],
// [Issue.Code] and [Issue.Subject] to identify what failed. A version or
// serialization mismatch skips the remaining rules for that profile.
//
// To collect violations across profiles, use [ValidateAllWithReport] and
// require both a nil error and [ValidationReport.OK]. An error or cancellation
// leaves [ValidationReport.Complete] false and preserves failures from
// completed profiles. [ValidationOptions.MaxIssues] limits the details kept
// per profile. Zero keeps all issues. [ValidationError.Count] always includes
// omitted issues.
//
// # Creating a bag
//
// [Profile.Requirements] returns an independent copy of the rules. Use it
// to choose the bag version, metadata and manifest algorithms for
// [bagit.CreateOptions]. If the profile requires no specific payload
// algorithm, choose one it permits. The writer defaults to SHA-512.
//
// A nil TagAlgorithms reuses the payload algorithms. If the profile forbids
// tag manifests, pass an empty, non-nil slice. Validate and verify the
// resulting bag before publishing it.
//
// # Profile versions and defaults
//
// [Profile.DocumentVersion] returns the Version assigned by the profile author.
// [Profile.SpecificationVersion] returns BagIt-Profile-Version, which
// defaults to 1.1.0. The package supports 1.1.0, 1.2.0, 1.3.0 and 1.4.0.
// [Read] lets you inspect profiles with other specification versions.
// For those versions, definition checks and bag validation return
// [ErrUnsupportedSpecificationVersion].
//
// [Profile.CheckDefinition] checks required profile information, conflicting
// rules and fields introduced after the declared specification version.
// It requires at least one accepted BagIt version and, if archives are
// permitted, at least one accepted media type.
//
//   - Serialization defaults to optional. An empty string is invalid. If
//     archives are required, both readers require Accept-Serialization.
//     List bare media types. Validation ignores case and any parameters on
//     the delivered type.
//   - Metadata fields are optional and repeatable by default. Labels use
//     Unicode case folding. If the values list is absent or empty, any value
//     is allowed. Otherwise each occurrence must match a listed value exactly.
//   - An omitted manifest or path allowlist imposes no restriction. An empty
//     list allows nothing. CheckDefinition rejects an empty Manifests-Allowed
//     because a bag needs a payload manifest.
//   - By default, fetch.txt is optional. A profile can specify
//     Fetch.txt-Required only if it permits fetch.txt.
//   - With Data-Empty set to true, the payload may contain at most one file,
//     which must be empty.
//
// # File paths
//
// Paths are relative to the bag root and use forward slashes. In allowlists,
// * matches zero or more characters, including slashes. All other characters
// are literal. Validation normalizes patterns and paths to Unicode NFC.
// Required paths match exactly first, then by NFC if the match is unambiguous.
// A required payload path ending in a slash names a directory that must
// contain at least one entry, such as a placeholder file or a subdirectory.
//
// Tag-Files-Allowed covers additional regular tag files. A profile can allow
// metadata/* without listing bagit.txt, the bag metadata file, fetch.txt or
// the standard manifests. Files listed in Tag-Files-Required must still
// match the allowlist when present. [bagit.Bag.TagFiles] skips symlinks and
// special files. If your policy forbids them anywhere in the bag, inspect
// each entry with [io/fs.WalkDir].
//
// [BagIt Profile]: https://bagit-profiles.github.io/bagit-profiles-specification/
package profile
