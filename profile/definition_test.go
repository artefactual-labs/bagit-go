package profile_test

import (
	"io/fs"
	"strings"
	"testing"

	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit/profile"
)

const fullInfo = `"BagIt-Profile-Info":{
	"BagIt-Profile-Identifier":"` + profileID + `", "BagIt-Profile-Version":"1.4.0",
	"Source-Organization":"Repository", "External-Description":"Deposit", "Version":"1"
}`

func TestProfileRuleTypes(t *testing.T) {
	_, err := profile.Read(nil)
	assert.ErrorIs(t, err, fs.ErrInvalid)
	for _, rule := range []string{
		`"Manifests-Allowed":null`, `"Manifests-Required":[null]`,
		`"Allow-Fetch.txt":null`, `"Data-Empty":null`,
		`"Fetch.txt-Required":null`, `"Serialization":null`, `"Serialization":""`,
		`"Bag-Info":null`, `"Bag-Info":{"x":null}`, `"Bag-Info":{"x":{"required":null}}`,
		`"Bag-Info":{"x":{"values":[null]}}`, `"Bag-Info":{"x":{"repeatable":null}}`,
		`"Bag-Info":{"x":{"values":null}}`, `"Bag-Info":{"x":{"description":null}}`,
		`"Accept-BagIt-Version":null`, `"Accept-Serialization":null`,
		`"Tag-Manifests-Allowed":null`, `"Tag-Manifests-Required":null`,
		`"Tag-Files-Allowed":null`, `"Tag-Files-Required":null`,
		`"Payload-Files-Allowed":null`, `"Payload-Files-Required":null`,
		`"Bag-Info":{"x":{"required":"true"}}`, `"Data-Empty":1`,
	} {
		t.Run(rule, func(t *testing.T) {
			_, err := profile.Read(strings.NewReader("{" + fullInfo + "," + rule + "}"))
			assert.ErrorIs(t, err, profile.ErrInvalid)
		})
	}
	p, err := profile.Read(strings.NewReader(`{` + fullInfo + `,
		"Extension":null, "Extension2":[null,{"sub":null}],
		"Bag-Info":{"Note":{"example":null,"values":[]}},
		"Accept-BagIt-Version":["1.0"],"Accept-Serialization":["application/zip"]
	}`))
	assert.NilError(t, err)
	assert.NilError(t, p.CheckDefinition())
	r := p.Requirements()
	assert.Assert(t, r.AllowFetch)
	assert.Assert(t, !r.RequireFetch)
	assert.Assert(t, r.Metadata["Note"].Repeatable)
	assert.Equal(t, r.Serialization, "optional")
	assert.Assert(t, r.AllowedTagFiles == nil)
	assert.Assert(t, r.AllowedPayloadPaths == nil)
}

func TestProfileContradictions(t *testing.T) {
	for _, rule := range []string{
		`"Serialization":"required"`, `"Serialization":"unknown"`, `"Accept-Serialization":["zip"]`,
		`"Accept-Serialization":["application/zip; profile=A"]`,
		`"Accept-Serialization":["application/zip; profile*=unknown''A"]`,
		`"Allow-Fetch.txt":false,"Fetch.txt-Required":true`,
		`"Manifests-Required":["sha256"],"Manifests-Allowed":["sha512"]`,
		`"Tag-Manifests-Required":["md5"],"Tag-Manifests-Allowed":[]`,
		`"Tag-Files-Required":["data/a"]`, `"Tag-Files-Required":["../bad"]`,
		`"Tag-Files-Required":["a"],"Tag-Files-Allowed":["b"]`,
		`"Payload-Files-Required":["a"]`, `"Payload-Files-Required":["data/../bad"]`,
		`"Payload-Files-Required":["data/a"],"Payload-Files-Allowed":["data/b"]`,
		`"Tag-Files-Allowed":["../*"]`, `"Payload-Files-Allowed":["data/objects/"]`,
		`"Bag-Info":{"A":{},"a":{}}`, `"Bag-Info":{"":{}}`,
		`"Bag-Info":{"Straße":{},"STRASSE":{}}`,
	} {
		t.Run(rule, func(t *testing.T) {
			_, err := profile.Read(strings.NewReader("{" + fullInfo + "," + rule + "}"))
			assert.ErrorIs(t, err, profile.ErrInvalid)
		})
	}
}

func TestCheckDefinitionRejectsImpossiblePolicies(t *testing.T) {
	for _, rule := range []string{
		`"Manifests-Allowed":[]`, `"Tag-Manifests-Allowed":["sha-512"]`,
		`"Manifests-Required":["manifest-sha256.txt"]`, `"Tag-Manifests-Required":[""]`,
		`"Allow-Fetch.txt":false,"Fetch.txt-Required":false`,
		`"Allow-Fetch.txt":false,"Tag-Files-Required":["fetch.txt"]`,
		`"Data-Empty":true,"Payload-Files-Required":["data/a","data/b"]`,
		`"Payload-Files-Required":["data/a","data/a/b"]`,
		`"Payload-Files-Required":["data/dir/a","data/dir-2","data/dir"]`,
		`"Payload-Files-Required":["data/a/","data/a"]`,
		`"Tag-Files-Required":["notes/doc","notes"]`,
		`"Tag-Files-Required":["manifest-sha512.txt"],"Manifests-Allowed":["sha256"]`,
		`"Tag-Files-Required":["tagmanifest-sha256.txt"],"Tag-Manifests-Allowed":[]`,
		`"Bag-Info":{"bagit-profile-identifier":{"values":["https://different.example.org/"]}}`,
	} {
		t.Run(rule, func(t *testing.T) {
			p, err := profile.Read(strings.NewReader(`{` + fullInfo + `,"Serialization":"forbidden","Accept-BagIt-Version":["1.0"],` + rule + `}`))
			assert.NilError(t, err)
			assert.ErrorIs(t, p.CheckDefinition(), profile.ErrInvalid)
		})
	}
}

func TestProfileInformation(t *testing.T) {
	for _, tc := range []struct{ key, value string }{
		{"BagIt-Profile-Identifier", "relative/path"},
		{"BagIt-Profile-Identifier", "https://example.org/a?x=%ZZ"},
		{"BagIt-Profile-Identifier", "https://example.org/a b"},
		{"BagIt-Profile-Identifier", "https://example.org/a\\\\b"},
		{"bagit-profile-version", "1.4.0"},
	} {
		raw := `{"BagIt-Profile-Info":{"` + tc.key + `":"` + tc.value + `"`
		if tc.key != "BagIt-Profile-Identifier" {
			raw += `,"BagIt-Profile-Identifier":"` + profileID + `"`
		}
		_, err := profile.Read(strings.NewReader(raw + "}}"))
		assert.ErrorIs(t, err, profile.ErrInvalid)
	}
}

func TestStrictRead(t *testing.T) {
	const directory = `,"Accept-BagIt-Version":["1.0"],"Serialization":"forbidden"`
	const complete = `{` + fullInfo + directory
	strict := profile.ReadOptions{Strict: true}
	for _, tc := range []struct {
		name, doc, field string
	}{
		{"unknown rule", complete + `,"Payload-File-Required":["data/a"]}`, "Payload-File-Required"},
		{"unknown parameter", complete + `,"Bag-Info":{"Note":{"require":true}}}`, "require"},
		{"extension", complete + `,"Local-Rule":null}`, "Local-Rule"},
		{"profile information", strings.Replace(complete, `"Version":"1"`, `"Version":"1","Local":"abc"`, 1) + "}", "Local"},
		{"incomplete", `{` + fullInfo + `,"Serialization":"forbidden"}`, "Accept-BagIt-Version"},
		{"inconsistent", complete + `,"Data-Empty":true,"Payload-Files-Required":["data/a","data/b"]}`, "Data-Empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := profile.Read(strings.NewReader(tc.doc))
			assert.NilError(t, err)
			p, err := profile.ReadWithOptions(strings.NewReader(tc.doc), strict)
			assert.Assert(t, p == nil)
			assert.ErrorIs(t, err, profile.ErrInvalid)
			assert.ErrorContains(t, err, tc.field)
		})
	}
	doc := strings.Replace(complete, "1.4.0", "99.0.0", 1) + "}"
	_, err := profile.ReadWithOptions(strings.NewReader(doc), strict)
	assert.ErrorIs(t, err, profile.ErrUnsupportedSpecificationVersion)
}

func TestStrictReadAllowsCustomMetadata(t *testing.T) {
	doc := `{` + fullInfo + `,"Accept-BagIt-Version":["1.0"],"Accept-Serialization":["Application/ZIP"],
		"Bag-Info":{"Local-Field":{"required":true},"BagIt-Profile-Identifier":{"values":["` + profileID + `"]}},
		"Data-Empty":true,"Payload-Files-Required":["data/","data/a","data/a"],
		"Tag-Files-Required":["metadata/manifest-sha512.txt","manifest-sha256.txt"],
		"Manifests-Allowed":["sha256"]}`
	p, err := profile.ReadWithOptions(strings.NewReader(doc), profile.ReadOptions{Strict: true})
	assert.NilError(t, err)
	assert.Assert(t, p.Requirements().Metadata["Local-Field"].Required)
	assert.NilError(t, p.CheckSerialization("application/zip; name=bag.zip"))
	assert.ErrorIs(t, p.CheckSerialization("application/tar; name=bag.zip"), profile.ErrViolation)
}

func FuzzReadProfile(f *testing.F) {
	f.Add(`{` + fullInfo + `,"Serialization":"forbidden","Accept-BagIt-Version":["1.0"]}`)
	f.Add(`{` + fullInfo + `,"Payload-Files-Allowed":["data/objects/*"],"Tag-Files-Allowed":[]}`)
	f.Add(`{` + fullInfo + `,"Bag-Info":{"Note":{"required":null}}}`)
	f.Add(`{"BagIt-Profile-Info":null}`)
	f.Add(`{` + fullInfo + `,"Serialization":"forbidden","Accept-BagIt-Version":["1.0"],"Bag-Info":{"Note":{"require":true}}}`)
	f.Fuzz(func(t *testing.T, document string) {
		if len(document) > 64<<10 {
			t.Skip()
		}
		strict, strictErr := profile.ReadWithOptions(strings.NewReader(document), profile.ReadOptions{Strict: true})
		p, err := profile.Read(strings.NewReader(document))
		if strictErr == nil {
			assert.NilError(t, err)
			assert.NilError(t, strict.CheckDefinition())
			assert.DeepEqual(t, strict.Requirements(), p.Requirements())
		}
		if err != nil {
			assert.ErrorIs(t, err, profile.ErrInvalid)
			return
		}
		assert.Assert(t, p.Identifier() != "")
		req := p.Requirements()
		if err := p.CheckDefinition(); err == nil {
			assert.Assert(t, len(req.BagItVersions) > 0)
			for _, version := range req.BagItVersions {
				assert.NilError(t, p.CheckVersion(version))
			}
			if req.Serialization != "required" {
				assert.NilError(t, p.CheckSerialization(""))
			}
		}
	})
}
