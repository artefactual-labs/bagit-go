package profile_test

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"testing/iotest"

	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
	"go.artefactual.dev/bagit/profile"
)

const (
	profileID   = "https://example.org/bagit/profile"
	declaration = "BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n"
)

func TestReadProfilePreservesReaderErrors(t *testing.T) {
	const document = `{"BagIt-Profile-Info":{"BagIt-Profile-Identifier":"` + profileID + `"}}`
	for _, tc := range []struct {
		name, prefix string
		sameRead     bool
	}{
		{name: "before JSON"},
		{name: "after JSON", prefix: document},
		{name: "with JSON", prefix: document, sameRead: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := errors.New("profile transport failed")
			source := io.MultiReader(strings.NewReader(tc.prefix), iotest.ErrReader(want))
			if tc.sameRead {
				want = iotest.ErrTimeout
				source = iotest.DataErrReader(iotest.TimeoutReader(strings.NewReader(tc.prefix)))
			}
			_, err := profile.Read(source)
			assert.ErrorIs(t, err, want)
			assert.Assert(t, !errors.Is(err, profile.ErrInvalid))
		})
	}

	_, err := profile.Read(strings.NewReader(document + ` {}`))
	assert.ErrorIs(t, err, profile.ErrInvalid)
	_, err = profile.Read(strings.NewReader(document[:len(document)-1]))
	assert.ErrorIs(t, err, profile.ErrInvalid)
}

func TestReadProfileRejectsAmbiguousJSON(t *testing.T) {
	const prefix = `{"BagIt-Profile-Info":{"BagIt-Profile-Identifier":"` + profileID + `"}`
	for _, tc := range []struct {
		name  string
		rules string
		want  string
	}{
		{name: "duplicate rule", rules: `,"Manifests-Required":["sha256"],"Manifests-Required":[]`},
		{name: "duplicate nested rule", rules: `,"Bag-Info":{"Contact-Name":{"required":true,"required":false}}`},
		{name: "duplicate extension field", rules: `,"Example-Extension":{"count":1,"count":2}`},
		{name: "invalid UTF-8", rules: ",\"Example-Extension\":\"\xff\""},
		{name: "miscapitalized rule", rules: `,"manifests-required":["sha256"]`, want: `"manifests-required" must be spelled "Manifests-Required"`},
		{name: "correct and miscapitalized rule", rules: `,"Manifests-Required":["sha256"],"manifests-required":[]`, want: `"manifests-required" must be spelled "Manifests-Required"`},
		{name: "miscapitalized metadata rule", rules: `,"Bag-Info":{"Contact-Name":{"Required":true}}`, want: `"Required" must be spelled "required"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := profile.Read(strings.NewReader(prefix + tc.rules + "}"))
			assert.ErrorIs(t, err, profile.ErrInvalid)
			if tc.want != "" {
				assert.ErrorContains(t, err, tc.want)
			}
		})
	}
}

func TestReadProfileAcceptsExtensionFields(t *testing.T) {
	p := testProfile(t, `,
		"Example-Extension":{"content":[true,null,1e1000]},
		"Bag-Info":{"Contact-Name":{"required":true,"description":"Contact for the deposit"}}`)
	assert.Equal(t, p.Identifier(), profileID)
	assert.Equal(t, p.Requirements().Metadata["Contact-Name"].Description, "Contact for the deposit")
}

func TestCheckDefinitionUsesProfileSpecificationVersion(t *testing.T) {
	const info = `{"BagIt-Profile-Info":{"BagIt-Profile-Identifier":"` + profileID + `","Source-Organization":"Example","External-Description":"A deposit profile","Version":"draft-2"`
	const directory = `,"Serialization":"forbidden","Accept-BagIt-Version":["1.0"]`
	for _, tc := range []struct {
		name, versionField, rules, wantVersion string
		wantError                              string
	}{
		{name: "omitted specification version", rules: directory, wantVersion: "1.1.0"},
		{name: "tag allowlist in 1.2", versionField: `,"BagIt-Profile-Version":"1.2.0"`, rules: directory + `,"Tag-Files-Allowed":[]`, wantVersion: "1.2.0"},
		{name: "manifest allowlist in 1.3", versionField: `,"BagIt-Profile-Version":"1.3.0"`, rules: directory + `,"Manifests-Allowed":["sha512"]`, wantVersion: "1.3.0"},
		{name: "payload paths in 1.4", versionField: `,"BagIt-Profile-Version":"1.4.0"`, rules: directory + `,"Payload-Files-Allowed":[]`, wantVersion: "1.4.0"},
		{name: "payload rule predates its specification", versionField: `,"BagIt-Profile-Version":"1.3.0"`, rules: directory + `,"Data-Empty":false`, wantVersion: "1.3.0", wantError: "Data-Empty requires"},
		{name: "missing media types", rules: `,"Accept-BagIt-Version":["1.0"]`, wantVersion: "1.1.0", wantError: "optional serialization requires Accept-Serialization"},
		{name: "missing bag versions", rules: `,"Serialization":"forbidden"`, wantVersion: "1.1.0", wantError: "Accept-BagIt-Version requires"},
		{name: "invalid bag version", rules: `,"Serialization":"forbidden","Accept-BagIt-Version":["v1"]`, wantVersion: "1.1.0", wantError: "invalid BagIt version"},
		{name: "empty specification version", versionField: `,"BagIt-Profile-Version":""`, rules: directory, wantError: "BagIt-Profile-Version is empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := profile.Read(strings.NewReader(info + tc.versionField + "}" + tc.rules + "}"))
			assert.NilError(t, err)
			assert.Equal(t, p.DocumentVersion(), "draft-2")
			assert.Equal(t, p.SpecificationVersion(), tc.wantVersion)
			err = p.CheckDefinition()
			if tc.wantError == "" {
				assert.NilError(t, err)
			} else {
				assert.ErrorIs(t, err, profile.ErrInvalid)
				assert.ErrorContains(t, err, tc.wantError)
			}
		})
	}
	sparse := testProfile(t, directory)
	err := sparse.CheckDefinition()
	assert.ErrorIs(t, err, profile.ErrInvalid)
	for _, key := range []string{"Source-Organization", "External-Description", "Version"} {
		assert.ErrorContains(t, err, "BagIt-Profile-Info requires "+key)
	}
}

func TestUnsupportedSpecificationVersionPreventsValidation(t *testing.T) {
	p, err := profile.Read(strings.NewReader(`{"BagIt-Profile-Info":{"BagIt-Profile-Identifier":"` + profileID + `","BagIt-Profile-Version":"99.0.0"}}`))
	assert.NilError(t, err)
	assert.Equal(t, p.SpecificationVersion(), "99.0.0")
	assert.ErrorIs(t, p.CheckDefinition(), profile.ErrUnsupportedSpecificationVersion)
	assert.ErrorIs(t, p.CheckVersion("1.0"), profile.ErrUnsupportedSpecificationVersion)
	assert.ErrorIs(t, p.CheckSerialization(""), profile.ErrUnsupportedSpecificationVersion)
	bag, err := bagit.Open(fstest.MapFS{"bagit.txt": {Data: []byte(declaration)}})
	assert.NilError(t, err)
	assert.ErrorIs(t, p.Validate(t.Context(), bag, profile.ValidationOptions{}), profile.ErrUnsupportedSpecificationVersion)
}

func TestDeclaredIdentifiersPreserveMetadataOrder(t *testing.T) {
	const second = profileID + "/second"
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt": {Data: []byte(declaration)},
		"bag-info.txt": {Data: []byte("bagit-profile-identifier: " + second + "\n" +
			"Contact-Name: Alice\nBagIt-Profile-Identifier: " + profileID + "\nBagIt-Profile-Identifier: " + second + "\n")},
	})
	assert.NilError(t, err)
	got, err := profile.DeclaredIdentifiers(t.Context(), bag)
	assert.NilError(t, err)
	assert.DeepEqual(t, got, []string{second, profileID})
}

func TestProfileIdentifierMatching(t *testing.T) {
	p := testProfile(t, "")
	for _, tc := range []struct {
		label string
		match bool
	}{
		{"BagIt-Profile-Identifier", true},
		{"bagit-profile-identifier", true},
		{"Bag\u0130t-Profile-Identifier", false}, // Dotted capital I.
		{"BagIt-Profile-\u0130dentifier", false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "bag")
			assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{}, dir, bagit.CreateOptions{
				Metadata: []bagit.MetadataField{{Label: tc.label, Value: profileID}},
			}))
			bag, err := bagit.Open(os.DirFS(dir))
			assert.NilError(t, err)
			ids, err := profile.DeclaredIdentifiers(t.Context(), bag)
			assert.NilError(t, err)
			err = p.Validate(t.Context(), bag, profile.ValidationOptions{})
			if tc.match {
				assert.DeepEqual(t, ids, []string{profileID})
				assert.NilError(t, err)
			} else {
				assert.Equal(t, len(ids), 0)
				assert.ErrorIs(t, err, profile.ErrViolation)
			}
		})
	}
}

func TestProfileWriterAlgorithms(t *testing.T) {
	p := testProfile(t, `,"Manifests-Required":["sha512","sha256","sha512"],"Tag-Manifests-Required":["sha256","sha256"]`)
	rules := p.Requirements()
	assert.DeepEqual(t, rules.RequiredPayloadAlgorithms, []string{"sha512", "sha256"})
	assert.DeepEqual(t, rules.RequiredTagAlgorithms, []string{"sha256"})
	dir := filepath.Join(t.TempDir(), "bag")
	assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{}, dir, bagit.CreateOptions{
		Algorithms:    rules.RequiredPayloadAlgorithms,
		TagAlgorithms: rules.RequiredTagAlgorithms,
		Metadata:      []bagit.MetadataField{{Label: "BagIt-Profile-Identifier", Value: p.Identifier()}},
	}))
	bag, err := bagit.Open(os.DirFS(dir))
	assert.NilError(t, err)
	assert.NilError(t, p.Validate(t.Context(), bag, profile.ValidationOptions{}))
}

func TestProfilePathRules(t *testing.T) {
	p := testProfile(t, `,
		"Tag-Files-Allowed":["metadata/catalog/*","metadata/café.txt"],
		"Tag-Files-Required":["metadata/café.txt"],
		"Payload-Files-Allowed":["data/objects/*","data/cafe\u0301[1].txt"],
		"Payload-Files-Required":["data/objects/"]`)
	files := fstest.MapFS{
		"bagit.txt":                   {Data: []byte(declaration)},
		"bag-info.txt":                {Data: []byte("BagIt-Profile-Identifier: " + profileID + "\n")},
		"manifest-sha512.txt":         {},
		"tagmanifest-sha512.txt":      {},
		"fetch.txt":                   {},
		"metadata/cafe\u0301.txt":     {},
		"metadata/catalog/nested/doc": {},
		"data/objects":                {Mode: fs.ModeDir},
		"data/objects/.keep":          {},
		"data/café[1].txt":            {},
	}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	assert.NilError(t, p.Validate(t.Context(), bag, profile.ValidationOptions{}))

	delete(files, "data/objects/.keep")
	files["README.txt"] = &fstest.MapFile{}
	files["data/café1.txt"] = &fstest.MapFile{}
	err = p.Validate(t.Context(), bag, profile.ValidationOptions{})
	var violations *profile.ValidationError
	assert.Assert(t, errors.As(err, &violations))
	assert.DeepEqual(t, violations.Issues, []profile.Issue{
		{Rule: "Tag-Files-Allowed", Code: profile.CodeNotAllowed, Subject: "README.txt", Message: "tag file is not accepted"},
		{Rule: "Payload-Files-Allowed", Code: profile.CodeNotAllowed, Subject: "data/café1.txt", Message: "payload file is not accepted"},
		{Rule: "Payload-Files-Required", Code: profile.CodeEmptyDirectory, Subject: "data/objects/", Message: "required directory is empty"},
	})
}

func TestRequirementsReturnsIndependentRules(t *testing.T) {
	p := testProfile(t, `,
		"Bag-Info":{"Contact-Name":{"required":true,"values":["Alice"]}},
		"Manifests-Required":["sha256"],"Tag-Manifests-Allowed":[],
		"Tag-Files-Required":["metadata/catalog.json"],
		"Payload-Files-Allowed":["data/objects/*"],
		"Accept-BagIt-Version":["1.0"],"Serialization":"required",
		"Accept-Serialization":["Application/ZIP"],"Allow-Fetch.txt":false`)
	want := profile.Requirements{
		Metadata: map[string]profile.MetadataRequirement{
			"Contact-Name": {Required: true, Repeatable: true, Values: []string{"Alice"}},
		},
		RequiredPayloadAlgorithms: []string{"sha256"},
		AllowedTagAlgorithms:      []string{},
		RequiredTagFiles:          []string{"metadata/catalog.json"},
		AllowedPayloadPaths:       []string{"data/objects/*"},
		BagItVersions:             []string{"1.0"},
		Serialization:             "required",
		SerializationMediaTypes:   []string{"application/zip"},
	}
	got := p.Requirements()
	assert.DeepEqual(t, got, want)
	got.Metadata["Contact-Name"].Values[0] = "Bob"
	delete(got.Metadata, "Contact-Name")
	got.RequiredPayloadAlgorithms[0] = "sha512"
	got.SerializationMediaTypes[0] = "application/tar"
	assert.DeepEqual(t, p.Requirements(), want)
}

func TestConcurrentProfileValidation(t *testing.T) {
	p := testProfile(t, `,"Bag-Info":{"Note":{"required":true,"values":["original"]}},
		"Payload-Files-Allowed":["data/*"],"Tag-Files-Allowed":["metadata/*"]`)
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt":       {Data: []byte(declaration)},
		"bag-info.txt":    {Data: []byte("BagIt-Profile-Identifier: " + profileID + "\nNote: original\n")},
		"data/object":     {},
		"metadata/custom": {},
	})
	assert.NilError(t, err)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			// A writer can tailor its own copy while other readers validate.
			rules := p.Requirements()
			rules.Metadata["Note"].Values[0] = "changed"
			rules.AllowedPayloadPaths[0] = "data/none"
			if err := p.Validate(t.Context(), bag, profile.ValidationOptions{}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

func TestCheckVersionAndSerializationBeforeOpeningBag(t *testing.T) {
	p := testProfile(t, `,"Accept-BagIt-Version":["1.0"],"Serialization":"required","Accept-Serialization":["application/zip"]`)
	assert.NilError(t, p.CheckVersion("1.0"))
	assert.NilError(t, p.CheckSerialization("Application/ZIP"))
	assert.ErrorIs(t, p.CheckSerialization("zip"), fs.ErrInvalid)
	for _, tc := range []struct {
		err  error
		rule string
	}{
		{p.CheckVersion("0.97"), "Accept-BagIt-Version"},
		{p.CheckSerialization(""), "Serialization"},
		{p.CheckSerialization("application/tar"), "Accept-Serialization"},
		{testProfile(t, `,"Serialization":"forbidden"`).CheckSerialization("application/zip"), "Serialization"},
	} {
		assert.ErrorIs(t, tc.err, profile.ErrViolation)
		var failure *profile.ValidationError
		assert.Assert(t, errors.As(tc.err, &failure))
		assert.Equal(t, failure.ProfileIdentifier, profileID)
		assert.Equal(t, len(failure.Issues), 1)
		assert.Equal(t, failure.Issues[0].Rule, tc.rule)
	}
}

func TestValidateAllGroupsViolationsByProfile(t *testing.T) {
	const secondID = profileID + "/second"
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt":    {Data: []byte(declaration)},
		"bag-info.txt": {Data: []byte("BagIt-Profile-Identifier: " + profileID + "\nBagIt-Profile-Identifier: " + secondID + "\n")},
	})
	assert.NilError(t, err)
	first := testProfile(t, `,"Bag-Info":{"Contact-Name":{"required":true}}`)
	passing := testProfile(t, "")
	second, err := profile.Read(strings.NewReader(`{"BagIt-Profile-Info":{"BagIt-Profile-Identifier":"` + secondID + `"},"Tag-Files-Required":["catalog.json"]}`))
	assert.NilError(t, err)
	opts := profile.ValidationOptions{}
	assert.NilError(t, profile.ValidateAll(t.Context(), bag, opts, passing))
	err = profile.ValidateAll(t.Context(), bag, opts, passing, first, nil)
	assert.ErrorIs(t, err, profile.ErrViolation)
	failure, ok := errors.AsType[*profile.ValidationError](err)
	assert.Assert(t, ok)
	assert.Equal(t, failure.ProfileIdentifier, profileID)

	report, err := profile.ValidateAllWithReport(t.Context(), bag, opts, passing)
	assert.NilError(t, err)
	assert.Assert(t, report.OK())
	report, err = profile.ValidateAllWithReport(t.Context(), bag, opts, first, passing, second)
	assert.NilError(t, err)
	assert.Assert(t, report.Complete)
	assert.Assert(t, !report.OK())
	failures := report.Failures
	assert.Equal(t, len(failures), 2)
	assert.Equal(t, failures[0].ProfileIdentifier, profileID)
	assert.Equal(t, failures[0].Issues[0].Rule, "Bag-Info")
	assert.Equal(t, failures[1].ProfileIdentifier, secondID)
	assert.Equal(t, failures[1].Issues[0].Rule, "Tag-Files-Required")

	partial, err := profile.ValidateAllWithReport(t.Context(), bag, opts, first, nil, second)
	assert.ErrorIs(t, err, profile.ErrInvalid)
	assert.Assert(t, !partial.Complete)
	assert.Assert(t, !partial.OK())
	assert.DeepEqual(t, partial.Failures, failures[:1])

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	report, err = profile.ValidateAllWithReport(ctx, bag, opts, first)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Assert(t, !report.OK())
	assert.Equal(t, len(report.Failures), 0)
}

func testProfile(t *testing.T, rules string) *profile.Profile {
	t.Helper()
	p, err := profile.Read(strings.NewReader(`{"BagIt-Profile-Info":{"BagIt-Profile-Identifier":"` + profileID + `"}` + rules + `}`))
	assert.NilError(t, err)
	return p
}

func TestProfileRequiresManifestFiles(t *testing.T) {
	p := testProfile(t, `,"Manifests-Required":["sha256"],"Tag-Manifests-Required":["sha256"]`)
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt":              {Data: []byte(declaration)},
		"bag-info.txt":           {Data: []byte("BagIt-Profile-Identifier: " + profileID + "\n")},
		"manifest-sha256.txt":    {Mode: fs.ModeDir},
		"tagmanifest-sha256.txt": {Mode: fs.ModeDir},
	})
	assert.NilError(t, err)
	err = p.Validate(t.Context(), bag, profile.ValidationOptions{})
	var violation *profile.ValidationError
	assert.Assert(t, errors.As(err, &violation))
	assert.DeepEqual(t, violation.Issues, []profile.Issue{
		{Rule: "Manifests-Required", Code: profile.CodeMissing, Subject: "sha256", Message: "required manifest is missing"},
		{Rule: "Tag-Manifests-Required", Code: profile.CodeMissing, Subject: "sha256", Message: "required manifest is missing"},
	})
}

func TestProfileValidationWithCallerMediaType(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "bag")
	assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{}, directory, bagit.CreateOptions{
		Metadata: []bagit.MetadataField{{Label: "BagIt-Profile-Identifier", Value: profileID}},
	}))
	bag, err := bagit.Open(os.DirFS(directory))
	assert.NilError(t, err)
	required := testProfile(t, `,"Serialization":"required","Accept-Serialization":["application/tar+gzip","application/x-7z-compressed"]`)
	forbidden := testProfile(t, `,"Serialization":"forbidden"`)
	for _, tc := range []struct {
		name, mediaType string
		profile         *profile.Profile
		wantRule        string
	}{
		{name: "caller unpacked gzip TAR", mediaType: "Application/Tar+Gzip", profile: required},
		{name: "caller unpacked 7z", mediaType: "application/x-7z-compressed", profile: required},
		{name: "required evidence missing", profile: required, wantRule: "Serialization"},
		{name: "media type rejected", mediaType: "application/zip", profile: required, wantRule: "Accept-Serialization"},
		{name: "serialization forbidden", mediaType: "application/tar+gzip", profile: forbidden, wantRule: "Serialization"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.profile.Validate(t.Context(), bag, profile.ValidationOptions{
				SerializationMediaType: tc.mediaType,
			})
			if tc.wantRule == "" {
				assert.NilError(t, err)
				return
			}
			var violations *profile.ValidationError
			assert.Assert(t, errors.As(err, &violations))
			assert.Equal(t, len(violations.Issues), 1)
			assert.Equal(t, violations.Issues[0].Rule, tc.wantRule)
		})
	}
	err = required.Validate(t.Context(), bag, profile.ValidationOptions{
		SerializationMediaType: "tar.gz",
	})
	assert.ErrorIs(t, err, fs.ErrInvalid)
}

func TestProfileViolationsOnValidBag(t *testing.T) {
	p := testProfile(t, `,
		"Bag-Info":{"Contact-Name":{"required":true,"repeatable":false,"values":["Alice"]}},
		"Manifests-Required":["sha256"],"Manifests-Allowed":["sha256"],
		"Tag-Manifests-Required":["sha224"],
		"Tag-Files-Required":["metadata/catalog.json"],
		"Fetch.txt-Required":true,
		"Payload-Files-Allowed":["data/approved/*"],
		"Payload-Files-Required":["data/approved/file.txt","data/approved/"],
		"Data-Empty":true`)
	directory := filepath.Join(t.TempDir(), "bag")
	assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{"file.txt": {Data: []byte("payload")}}, directory, bagit.CreateOptions{
		Metadata: []bagit.MetadataField{
			{Label: "BagIt-Profile-Identifier", Value: profileID},
			{Label: "Contact-Name", Value: "Alice"},
			{Label: "Contact-Name", Value: "Bob"},
		},
	}))
	bag, err := bagit.Open(os.DirFS(directory))
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	err = p.Validate(t.Context(), bag, profile.ValidationOptions{})
	assert.ErrorIs(t, err, profile.ErrViolation)
	var violations *profile.ValidationError
	assert.Assert(t, errors.As(err, &violations))
	assert.Equal(t, violations.Count, 11)
	var rules []string
	var codes []profile.IssueCode
	for _, issue := range violations.Issues {
		codes = append(codes, issue.Code)
		rules = append(rules, issue.Rule+" "+issue.Subject)
	}
	assert.DeepEqual(t, codes, []profile.IssueCode{
		profile.CodeNotRepeatable, profile.CodeValueNotAllowed, profile.CodeMissing,
		profile.CodeNotAllowed, profile.CodeMissing, profile.CodeMissing,
		profile.CodeMissing, profile.CodeNotAllowed, profile.CodeDataNotEmpty,
		profile.CodeMissing, profile.CodeMissing,
	})
	assert.DeepEqual(t, rules, []string{
		"Bag-Info Contact-Name", "Bag-Info Contact-Name", "Manifests-Required sha256",
		"Manifests-Allowed sha512", "Tag-Manifests-Required sha224", "Tag-Files-Required metadata/catalog.json",
		"Fetch.txt-Required fetch.txt", "Payload-Files-Allowed data/file.txt", "Data-Empty data",
		"Payload-Files-Required data/approved/file.txt", "Payload-Files-Required data/approved/",
	})
}

func TestPublishedProfiles(t *testing.T) {
	t.Run("RDA BagPack", func(t *testing.T) {
		sample, profilePath := os.Getenv("BAGIT_RDA_EXAMPLE"), os.Getenv("BAGIT_RDA_PROFILE")
		if sample == "" || profilePath == "" {
			t.Skip("set BAGIT_RDA_EXAMPLE and BAGIT_RDA_PROFILE to test the published example")
		}
		bag, err := bagit.Open(os.DirFS(sample))
		assert.NilError(t, err)
		p := loadProfile(t, profilePath)
		assert.NilError(t, p.CheckDefinition())
		assert.NilError(t, p.Validate(t.Context(), bag, profile.ValidationOptions{}))
		assert.Assert(t, bag.CheckCompleteness(t.Context()) != nil)
	})
	t.Run("BagIt/RO", func(t *testing.T) {
		sample := os.Getenv("BAGIT_RO_EXAMPLE")
		if sample == "" {
			t.Skip("set BAGIT_RO_EXAMPLE to the published BagIt/RO repository")
		}
		p := loadProfile(t, filepath.Join(sample, "profile.json"))
		assert.NilError(t, p.CheckDefinition())
		original := os.DirFS(filepath.Join(sample, "example1"))
		bag, err := bagit.Open(original)
		assert.NilError(t, err)
		assert.ErrorContains(t, p.Validate(t.Context(), bag, profile.ValidationOptions{}), "archive evidence is required")
		var archive bytes.Buffer
		writer := zip.NewWriter(&archive)
		assert.NilError(t, writer.AddFS(original))
		assert.NilError(t, writer.Close())
		reader, err := zip.NewReader(bytes.NewReader(archive.Bytes()), int64(archive.Len()))
		assert.NilError(t, err)
		bag, err = bagit.Open(reader)
		assert.NilError(t, err)
		var violations *profile.ValidationError
		assert.Assert(t, errors.As(p.Validate(t.Context(), bag, profile.ValidationOptions{SerializationMediaType: "application/zip"}), &violations))
		assert.Equal(t, len(violations.Issues), 2)
		assert.Equal(t, violations.Issues[0].Rule, "Manifests-Required")
		assert.Equal(t, violations.Issues[0].Subject, "sha512")
		assert.Equal(t, violations.Issues[1].Rule, "Tag-Manifests-Required")
		assert.Equal(t, violations.Issues[1].Subject, "sha512")
		assert.NilError(t, bag.Verify(t.Context()))
		fetch, err := bag.FetchEntries(t.Context())
		assert.NilError(t, err)
		assert.Equal(t, len(fetch), 1)
		assert.Assert(t, fetch[0].Outstanding)
	})
}

func loadProfile(t *testing.T, name string) *profile.Profile {
	t.Helper()
	// #nosec G304 G703 -- The test runner selects the profile fixture by path.
	file, err := os.Open(name)
	assert.NilError(t, err)
	t.Cleanup(func() { assert.NilError(t, file.Close()) })
	p, err := profile.Read(file)
	assert.NilError(t, err)
	return p
}

func TestFetchPolicyUsesStoredSpelling(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "bag")
	assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{"a": {}}, dir, bagit.CreateOptions{
		Metadata: []bagit.MetadataField{{Label: "BagIt-Profile-Identifier", Value: profileID}},
		TagFiles: fstest.MapFS{"FETCH.TXT": {Data: []byte("https://example.org/a - data/a\n")}},
	}))
	bag, err := bagit.Open(os.DirFS(dir))
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))
	fetch, err := bag.FetchEntries(t.Context())
	assert.NilError(t, err)
	assert.Equal(t, len(fetch), 0)
	p := testProfile(t, `,"Allow-Fetch.txt":false,"Tag-Files-Required":["FETCH.TXT"]`)
	assert.NilError(t, p.Validate(t.Context(), bag, profile.ValidationOptions{}))
	p = testProfile(t, `,"Fetch.txt-Required":true`)
	assert.ErrorIs(t, p.Validate(t.Context(), bag, profile.ValidationOptions{}), profile.ErrViolation)
}

func TestProfileRuleMatrix(t *testing.T) {
	for _, tc := range []struct {
		name, rules string
		entries     fstest.MapFS
		violation   string
	}{
		{"empty payload", `"Data-Empty":true`, nil, ""},
		{"placeholder", `"Data-Empty":true`, fstest.MapFS{"data/.keep": {}}, ""},
		{"two placeholders", `"Data-Empty":true`, fstest.MapFS{"data/a": {}, "data/b": {}}, "Data-Empty"},
		{"nonempty", `"Data-Empty":true`, fstest.MapFS{"data/a": {Data: []byte("x")}}, "Data-Empty"},
		{"allow empty value list", `"Bag-Info":{"Note":{"values":[],"required":true}}`, nil, ""},
		{"allow repeat by default", `"Bag-Info":{"Note":{"values":["a","b"]}}`, nil, ""},
		{"case folded label", `"Bag-Info":{"Straße":{"required":true,"values":["value"]}}`, fstest.MapFS{
			"bag-info.txt": {Data: []byte("BagIt-Profile-Identifier: " + profileID + "\nSTRASSE: value\n")},
		}, ""},
		{"forbid repeat", `"Bag-Info":{"Note":{"repeatable":false}}`, nil, "Bag-Info"},
		{"forbid fetch", `"Allow-Fetch.txt":false`, fstest.MapFS{"fetch.txt": {}}, "Allow-Fetch.txt"},
		{"require fetch", `"Fetch.txt-Required":true`, fstest.MapFS{"fetch.txt": {}}, ""},
		{"empty tag allowlist", `"Tag-Files-Allowed":[]`, fstest.MapFS{"custom": {}}, "Tag-Files-Allowed"},
		{"unlisted symlink", `"Tag-Files-Allowed":[]`, fstest.MapFS{"link": {Mode: fs.ModeSymlink, Data: []byte("bagit.txt")}}, ""},
		{"nested manifest", `"Tag-Files-Allowed":[]`, fstest.MapFS{"meta/manifest-sha256.txt": {}}, "Tag-Files-Allowed"},
		{"nested tag manifest", `"Tag-Manifests-Required":["sha256"]`, fstest.MapFS{"meta/tagmanifest-sha256.txt": {}}, "Tag-Manifests-Required"},
		{"ordinary tag file", `"Tag-Files-Allowed":[]`, fstest.MapFS{"manifest.txt": {}}, "Tag-Files-Allowed"},
		{"manifest copy", `"Tag-Files-Allowed":[]`, fstest.MapFS{"manifest-sha256 (1).txt": {}}, "Tag-Files-Allowed"},
		{"required tag manifest copy", `"Tag-Files-Required":["tagmanifest-original copy.txt"],"Tag-Manifests-Allowed":[]`, fstest.MapFS{"tagmanifest-original copy.txt": {}}, ""},
		{"empty payload allowlist", `"Payload-Files-Allowed":[]`, fstest.MapFS{"data/x": {}}, "Payload-Files-Allowed"},
		{"unapproved empty directory", `"Payload-Files-Allowed":["data/a/*"]`, fstest.MapFS{"data/b": {Mode: fs.ModeDir}}, "Payload-Files-Allowed"},
		{"required subdirectory", `"Payload-Files-Required":["data/a/"]`, fstest.MapFS{"data/a/b": {Mode: fs.ModeDir}}, ""},
		{"empty payload root", `"Payload-Files-Required":["data/"]`, nil, "Payload-Files-Required"},
		{"file instead of directory", `"Payload-Files-Required":["data/a/"]`, fstest.MapFS{"data/a": {}}, "Payload-Files-Required"},
		{"directory instead of file", `"Payload-Files-Required":["data/a"]`, fstest.MapFS{"data/a/b": {}}, "Payload-Files-Required"},
		{"normalized directory", `"Payload-Files-Required":["data/é/"]`, fstest.MapFS{"data/e\u0301/b": {}, "data/é": {}}, ""},
		{"normalized file", `"Payload-Files-Required":["data/é"]`, fstest.MapFS{"data/e\u0301": {}}, ""},
		{"manifest algorithms", `"Manifests-Required":["sha256"],"Manifests-Allowed":["sha256"]`, nil, ""},
		{"disallowed payload algorithm", `"Manifests-Allowed":["sha512"]`, nil, "Manifests-Allowed"},
		{"no tag manifests", `"Tag-Manifests-Allowed":[]`, nil, ""},
		{"unexpected tag manifest", `"Tag-Manifests-Allowed":[]`, fstest.MapFS{"tagmanifest-sha256.txt": {}}, "Tag-Manifests-Allowed"},
		{"required tag manifest", `"Tag-Manifests-Required":["sha256"]`, fstest.MapFS{"tagmanifest-sha256.txt": {}}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := profile.Read(strings.NewReader(`{` + fullInfo + `,"Accept-BagIt-Version":["1.0"],"Serialization":"forbidden",` + tc.rules + `}`))
			assert.NilError(t, err)
			assert.NilError(t, p.CheckDefinition())
			files := fstest.MapFS{
				"bagit.txt":           {Data: []byte(declaration)},
				"bag-info.txt":        {Data: []byte("BagIt-Profile-Identifier: " + profileID + "\nNote: a\nNote: b\n")},
				"manifest-sha256.txt": {},
				"data":                {Mode: fs.ModeDir},
			}
			maps.Copy(files, tc.entries)
			bag, err := bagit.Open(files)
			assert.NilError(t, err)
			err = p.Validate(t.Context(), bag, profile.ValidationOptions{})
			if tc.violation == "" {
				assert.NilError(t, err)
				return
			}
			issues, ok := errors.AsType[*profile.ValidationError](err)
			assert.Assert(t, ok)
			assert.Equal(t, len(issues.Issues), 1)
			assert.Equal(t, issues.Issues[0].Rule, tc.violation)
		})
	}
}

func TestProfileStandardMetadataFile(t *testing.T) {
	p := testProfile(t, `,"Tag-Files-Allowed":[]`)
	for _, tc := range []struct {
		version, standard, extra string
	}{
		{"0.93", "package-info.txt", "bag-info.txt"},
		{"0.94", "package-info.txt", "bag-info.txt"},
		{"0.95", "package-info.txt", "bag-info.txt"},
		{"0.96", "bag-info.txt", "package-info.txt"},
		{"0.97", "bag-info.txt", "package-info.txt"},
		{"1.0", "bag-info.txt", "package-info.txt"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			files := fstest.MapFS{
				"bagit.txt": {Data: []byte(strings.Replace(declaration, "1.0", tc.version, 1))},
				tc.standard: {Data: []byte("BagIt-Profile-Identifier: " + profileID + "\n")},
				tc.extra:    {},
			}
			bag, err := bagit.Open(files)
			assert.NilError(t, err)
			err = p.Validate(t.Context(), bag, profile.ValidationOptions{})
			violation, ok := errors.AsType[*profile.ValidationError](err)
			assert.Assert(t, ok)
			assert.DeepEqual(t, violation.Issues, []profile.Issue{
				{Rule: "Tag-Files-Allowed", Code: profile.CodeNotAllowed, Subject: tc.extra, Message: "tag file is not accepted"},
			})
		})
	}
}

func TestProfileRequiresDeclaration(t *testing.T) {
	p := testProfile(t, "")
	bag, err := bagit.Open(fstest.MapFS{"bagit.txt": {Data: []byte(declaration)}})
	assert.NilError(t, err)
	err = p.Validate(t.Context(), bag, profile.ValidationOptions{})
	assert.ErrorIs(t, err, profile.ErrViolation)
	failure, ok := errors.AsType[*profile.ValidationError](err)
	assert.Assert(t, ok)
	assert.Equal(t, failure.Issues[0].Subject, "BagIt-Profile-Identifier")
	assert.Equal(t, failure.Issues[0].Code, profile.CodeMissing)
	assert.ErrorContains(t, err, profileID)
}

func TestProfileRejectsAmbiguousPaths(t *testing.T) {
	for _, tc := range []struct {
		name, rules, prefix, suffix string
	}{
		{"tag file", `,"Tag-Files-Required":["ǻ"]`, "", ""},
		{"payload file", `,"Payload-Files-Required":["data/ǻ"]`, "data/", ""},
		{"payload directory", `,"Payload-Files-Required":["data/ǻ/"]`, "data/", "/file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := testProfile(t, tc.rules)
			files := fstest.MapFS{
				"bagit.txt":    {Data: []byte(declaration)},
				"bag-info.txt": {Data: []byte("BagIt-Profile-Identifier: " + profileID + "\n")},
			}
			for _, name := range []string{"a\u030a\u0301", "å\u0301"} {
				files[tc.prefix+name+tc.suffix] = &fstest.MapFile{}
			}
			bag, err := bagit.Open(files)
			assert.NilError(t, err)
			err = p.Validate(t.Context(), bag, profile.ValidationOptions{})
			assert.ErrorIs(t, err, bagit.ErrAmbiguousPath)
			pathError, ok := errors.AsType[*bagit.BagError](err)
			assert.Assert(t, ok)
			assert.Equal(t, pathError.Path, tc.prefix+"ǻ")
			assert.Assert(t, !errors.Is(err, profile.ErrViolation))
			files[tc.prefix+"ǻ"+tc.suffix] = &fstest.MapFile{}
			assert.NilError(t, p.Validate(t.Context(), bag, profile.ValidationOptions{}))
		})
	}
}

func TestProfileInspectionErrors(t *testing.T) {
	p := testProfile(t, `,"Payload-Files-Allowed":["data/*"]`)
	opts := profile.ValidationOptions{}
	assert.ErrorIs(t, p.Validate(t.Context(), nil, opts), fs.ErrInvalid)
	_, err := profile.DeclaredIdentifiers(t.Context(), nil)
	assert.ErrorIs(t, err, fs.ErrInvalid)

	for _, tc := range []struct {
		name  string
		files fstest.MapFS
		want  error
	}{
		{"missing payload", nil, fs.ErrNotExist},
		{"payload link", fstest.MapFS{"data/link": {Mode: fs.ModeSymlink}}, bagit.ErrInvalidBag},
		{"invalid tag name", fstest.MapFS{"tag\x00name": {}}, bagit.ErrInvalidSourcePath},
		{"invalid payload name", fstest.MapFS{"data/bad\xff": {}}, bagit.ErrInvalidSourcePath},
		{"malformed metadata", fstest.MapFS{"bag-info.txt": {Data: []byte("malformed")}}, bagit.ErrInvalidBag},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := fstest.MapFS{"bagit.txt": {Data: []byte(declaration)}}
			maps.Copy(files, tc.files)
			bag, err := bagit.Open(files)
			assert.NilError(t, err)
			err = p.Validate(t.Context(), bag, opts)
			assert.ErrorIs(t, err, tc.want)
			assert.Assert(t, !errors.Is(err, profile.ErrViolation))
		})
	}
	files := fstest.MapFS{"bagit.txt": {Data: []byte(declaration)}}
	bag, err := bagit.Open(files)
	assert.NilError(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	assert.ErrorIs(t, p.Validate(ctx, bag, opts), context.Canceled)
	_, err = profile.DeclaredIdentifiers(ctx, bag)
	assert.ErrorIs(t, err, context.Canceled)
	delete(files, "bagit.txt")
	assert.ErrorIs(t, p.Validate(t.Context(), bag, opts), fs.ErrNotExist)
}
