package profile_test

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
	"go.artefactual.dev/bagit/profile"
)

// Compare the same deposit and profile document with both validators. Profiles
// 1.3 is the last rule set implemented by the pinned Python validator.
func TestPythonProfileValidator(t *testing.T) {
	python, validator := os.Getenv("BAGIT_PYTHON"), os.Getenv("BAGIT_PROFILES_VALIDATOR_DIR")
	if python == "" || validator == "" {
		t.Skip("set BAGIT_PYTHON and BAGIT_PROFILES_VALIDATOR_DIR to run the Python profile comparison")
	}
	dir := filepath.Join(t.TempDir(), "bag")
	assert.NilError(t, bagit.Create(t.Context(), fstest.MapFS{"item": {Data: []byte("payload")}}, dir, bagit.CreateOptions{
		Metadata: []bagit.MetadataField{
			{Label: "BagIt-Profile-Identifier", Value: profileID},
			{Label: "Note", Value: "Deposit"},
			{Label: "Subject", Value: "History"},
			{Label: "Subject", Value: "Art"},
		},
		TagFiles: fstest.MapFS{"catalog.txt": {Data: []byte("catalog")}},
	}))
	bag, err := bagit.Open(os.DirFS(dir))
	assert.NilError(t, err)
	assert.NilError(t, bag.Verify(t.Context()))

	// Supply the document directly, so the identifier is never fetched.
	const script = `
import json
import sys
import bagit

sys.path.insert(0, sys.argv[1])
import bagit_profile

doc = json.load(sys.stdin)
identifier = doc["BagIt-Profile-Info"]["BagIt-Profile-Identifier"]
p = bagit_profile.Profile(identifier, profile=doc, ignore_baginfo_tag_case=True)
try:
    p.validate_serialization(sys.argv[2])
except bagit_profile.ProfileValidationError:
    print("false")
else:
    print(json.dumps(p.validate(bagit.Bag(sys.argv[2]))))
`
	type metadata map[string]any
	for _, tc := range []struct {
		name, rule     string
		value          any
		goOK, pythonOK bool
	}{
		{"case-insensitive labels", "Bag-Info", metadata{"note": metadata{"required": true, "values": []string{"Deposit"}}}, true, true},
		{"missing label", "Bag-Info", metadata{"Contact-Email": metadata{"required": true}}, false, false},
		{"wrong value", "Bag-Info", metadata{"Note": metadata{"values": []string{"Other"}}}, false, false},
		{"repeated label", "Bag-Info", metadata{"Subject": metadata{"repeatable": false}}, false, false},
		{"required manifest", "Manifests-Required", []string{"sha512"}, true, true},
		{"disallowed manifest", "Manifests-Allowed", []string{"sha256"}, false, false},
		{"missing tag manifest", "Tag-Manifests-Required", []string{"sha256"}, false, false},
		{"disallowed tag manifest", "Tag-Manifests-Allowed", []string{}, false, false},
		{"required tag file", "Tag-Files-Required", []string{"catalog.txt"}, true, true},
		{"allowed tag pattern", "Tag-Files-Allowed", []string{"catalog.*"}, true, true},
		{"disallowed tag file", "Tag-Files-Allowed", []string{}, false, false},
		{"bag version", "Accept-BagIt-Version", []string{"0.97"}, false, false},
		{"archive required", "Serialization", "required", false, false},
		// An empty values list permits any value. Each repeated value is
		// checked individually. The Python validator differs in both cases.
		{"empty values", "Bag-Info", metadata{"Note": metadata{"values": []string{}}}, true, false},
		{"allowed repeated values", "Bag-Info", metadata{"Subject": metadata{"values": []string{"History", "Art"}}}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := map[string]any{
				"BagIt-Profile-Info": map[string]string{
					"BagIt-Profile-Identifier": profileID,
					"BagIt-Profile-Version":    "1.3.0",
					"Source-Organization":      "Repository",
					"External-Description":     "Deposit",
					"Version":                  "1",
				},
				"Bag-Info":             metadata{},
				"Manifests-Required":   []string{},
				"Accept-BagIt-Version": []string{"1.0"},
				"Accept-Serialization": []string{"application/zip"},
			}
			doc[tc.rule] = tc.value
			data, err := json.Marshal(doc)
			assert.NilError(t, err)
			p, err := profile.ReadWithOptions(bytes.NewReader(data), profile.ReadOptions{Strict: true})
			assert.NilError(t, err)
			err = p.Validate(t.Context(), bag, profile.ValidationOptions{})
			if tc.goOK {
				assert.NilError(t, err)
			} else {
				failure, ok := errors.AsType[*profile.ValidationError](err)
				assert.Assert(t, ok, "expected violation, got %v", err)
				assert.Equal(t, failure.Count, 1)
				assert.Equal(t, failure.Issues[0].Rule, tc.rule)
			}

			// #nosec G204 G702 -- The test runner selects the interpreter and pinned validator. The script is fixed.
			cmd := exec.CommandContext(t.Context(), python, "-B", "-I", "-c", script, validator, dir)
			cmd.Stdin = bytes.NewReader(data)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			assert.NilError(t, err, "%s", stderr.String())
			assert.Equal(t, strings.TrimSpace(string(out)), strconv.FormatBool(tc.pythonOK), "%s", stderr.String())
		})
	}
}
