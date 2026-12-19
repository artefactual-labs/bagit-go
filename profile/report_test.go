package profile_test

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"gotest.tools/v3/assert"

	"go.artefactual.dev/bagit"
	"go.artefactual.dev/bagit/profile"
)

func TestMaxIssuesPerProfile(t *testing.T) {
	const (
		secondID     = profileID + "/second"
		declarations = "BagIt-Profile-Identifier: " + profileID + "\nBagIt-Profile-Identifier: " + secondID + "\n"
	)
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt":    {Data: []byte(declaration)},
		"bag-info.txt": {Data: []byte(declarations)},
		"other.txt":    {},
		"data/file":    {},
	})
	assert.NilError(t, err)
	first := testProfile(t, `,"Bag-Info":{"Note":{"required":true}},"Tag-Files-Allowed":[],"Payload-Files-Allowed":[]`)
	second, err := profile.Read(strings.NewReader(`{
		"BagIt-Profile-Info":{"BagIt-Profile-Identifier":"` + secondID + `"},
		"Manifests-Required":["sha256","sha512"],"Tag-Files-Required":["catalog"]
	}`))
	assert.NilError(t, err)

	full, err := profile.ValidateAllWithReport(t.Context(), bag, profile.ValidationOptions{}, first, second)
	assert.NilError(t, err)
	assert.Equal(t, len(full.Failures), 2)
	for _, limit := range []int{1, 2, 3, 10} {
		opts := profile.ValidationOptions{MaxIssues: limit}
		report, err := profile.ValidateAllWithReport(t.Context(), bag, opts, first, second)
		assert.NilError(t, err)
		assert.Assert(t, report.Complete)
		assert.Assert(t, !report.OK())
		assert.Equal(t, len(report.Failures), 2)
		for i, failure := range report.Failures {
			assert.Equal(t, failure.Count, 3)
			assert.DeepEqual(t, failure.Issues, full.Failures[i].Issues[:min(limit, 3)])
		}
		err = first.Validate(t.Context(), bag, opts)
		assert.ErrorIs(t, err, profile.ErrViolation)
		assert.DeepEqual(t, err, report.Failures[0])
	}
}

func TestEmptyDirectoryFindings(t *testing.T) {
	p := testProfile(t, `,
		"Payload-Files-Required":["data/ab/","data/é/"],
		"Payload-Files-Allowed":["data/ab/*","data/é/*"]`)
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt":    {Data: []byte(declaration)},
		"bag-info.txt": {Data: []byte("BagIt-Profile-Identifier: " + profileID + "\n")},
		"data/a":       {Mode: fs.ModeDir},
		"data/ab/file": {},
		"data/c/d":     {Mode: fs.ModeDir},
		"data/e\u0301": {Mode: fs.ModeDir},
	})
	assert.NilError(t, err)
	// "ab" is a sibling of "a". The final, decomposed name matches the
	// required directory and must be checked even without a following entry.
	for _, limit := range []int{1, 3} {
		err = p.Validate(t.Context(), bag, profile.ValidationOptions{MaxIssues: limit})
		failure, ok := errors.AsType[*profile.ValidationError](err)
		assert.Assert(t, ok)
		assert.Equal(t, failure.Count, 3)
		assert.Equal(t, len(failure.Issues), limit)
		assert.Equal(t, failure.Issues[0].Subject, "data/a/")
		if limit == 3 {
			assert.Equal(t, failure.Issues[1].Subject, "data/c/d/")
			assert.Equal(t, failure.Issues[2].Subject, "data/é/")
			assert.Equal(t, failure.Issues[2].Code, profile.CodeEmptyDirectory)
		}
	}
}

func TestViolationSummaryOmitsMetadataValues(t *testing.T) {
	p := testProfile(t, `,"Bag-Info":{"Contact-Email":{"values":["accepted@example.org"]}}`)
	const rejected = "private@example.org"
	const metadata = "BagIt-Profile-Identifier: " + profileID + "\n"
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt":    {Data: []byte(declaration)},
		"bag-info.txt": {Data: []byte(metadata + strings.Repeat("Contact-Email: "+rejected+"\n", 1000))},
	})
	assert.NilError(t, err)
	for _, limit := range []int{0, 1} {
		err = p.Validate(t.Context(), bag, profile.ValidationOptions{MaxIssues: limit})
		failure, ok := errors.AsType[*profile.ValidationError](err)
		assert.Assert(t, ok)
		assert.Equal(t, failure.Count, 1000)
		if limit == 0 {
			assert.Equal(t, len(failure.Issues), 1000)
		} else {
			assert.Equal(t, len(failure.Issues), limit)
		}
		first := failure.Issues[0]
		assert.Equal(t, first.Code, profile.CodeValueNotAllowed)
		assert.Equal(t, first.Subject, "Contact-Email")
		assert.Assert(t, !strings.Contains(first.Message, rejected))
		summary := err.Error()
		assert.Assert(t, !strings.Contains(summary, rejected))
		assert.Assert(t, !strings.Contains(summary, "\n"))
		assert.Assert(t, len(summary) < 256)
		assert.ErrorContains(t, err, "999 more")
	}
}

func TestViolationSummaryQuotesLongSubject(t *testing.T) {
	p := testProfile(t, `,"Tag-Files-Allowed":[]`)
	name := "line\nbreak" + strings.Repeat("x", 4096)
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt":    {Data: []byte(declaration)},
		"bag-info.txt": {Data: []byte("BagIt-Profile-Identifier: " + profileID + "\n")},
		name:           {},
	})
	assert.NilError(t, err)
	err = p.Validate(t.Context(), bag, profile.ValidationOptions{})
	failure, ok := errors.AsType[*profile.ValidationError](err)
	assert.Assert(t, ok)
	assert.Equal(t, failure.Issues[0].Subject, name)
	assert.Assert(t, !strings.Contains(err.Error(), "\n"))
	assert.Assert(t, len(err.Error()) < 256)
}

func TestIncompleteValidationReport(t *testing.T) {
	bag, err := bagit.Open(fstest.MapFS{"bagit.txt": {Data: []byte(declaration)}})
	assert.NilError(t, err)
	first := testProfile(t, "")
	needsPayload := testProfile(t, `,"Payload-Files-Required":["data/README"]`)
	report, err := profile.ValidateAllWithReport(t.Context(), bag, profile.ValidationOptions{}, first, needsPayload)
	assert.ErrorIs(t, err, fs.ErrNotExist)
	assert.Assert(t, !report.OK())
	assert.Assert(t, !report.Complete)
	assert.Equal(t, len(report.Failures), 1)
	assert.Equal(t, report.Failures[0].Count, 1)
	assert.Equal(t, report.Failures[0].Issues[0].Subject, "BagIt-Profile-Identifier")

	for _, tc := range []struct {
		bag  *bagit.Bag
		opts profile.ValidationOptions
	}{
		{nil, profile.ValidationOptions{}},
		{bag, profile.ValidationOptions{MaxIssues: -1}},
		{bag, profile.ValidationOptions{SerializationMediaType: "zip"}},
	} {
		report, err := profile.ValidateAllWithReport(t.Context(), tc.bag, tc.opts, first)
		assert.ErrorIs(t, err, fs.ErrInvalid)
		assert.Assert(t, !report.OK())
		assert.Equal(t, len(report.Failures), 0)
	}
	var empty profile.ValidationReport
	assert.Assert(t, !empty.OK())
	var absent *profile.ValidationReport
	assert.Assert(t, !absent.OK())
}

// Interrupt a real directory walk after the metadata rules have run.
type interruptedPayload struct {
	fs.FS
	cancel      context.CancelFunc
	failListing bool
}

func (f interruptedPayload) ReadDir(name string) ([]fs.DirEntry, error) {
	if name != "data" {
		return fs.ReadDir(f.FS, name)
	}
	if f.failListing {
		return nil, fs.ErrPermission
	}
	entries, err := fs.ReadDir(f.FS, name)
	if f.cancel != nil {
		f.cancel()
	} else if len(entries) != 0 {
		entries[0] = unreadableInfo{entries[0]}
	}
	return entries, err
}

type unreadableInfo struct{ fs.DirEntry }

func (unreadableInfo) Info() (fs.FileInfo, error) { return nil, fs.ErrPermission }

func TestIssueLimitDoesNotHideInterruptedValidation(t *testing.T) {
	first := testProfile(t, "")
	second := testProfile(t, `,"Data-Empty":true`)
	for _, tc := range []struct {
		name               string
		failListing, empty bool
		want               error
	}{
		{"directory read failed", true, false, fs.ErrPermission},
		{"file inspection failed", false, false, fs.ErrPermission},
		{"canceled before first file", false, false, context.Canceled},
		{"canceled at end of walk", false, true, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Both profiles reach the issue limit on the missing declaration.
			files := fstest.MapFS{
				"bagit.txt": {Data: []byte(declaration)},
				"data":      {Mode: fs.ModeDir},
			}
			if !tc.empty {
				files["data/file"] = &fstest.MapFile{}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			source := interruptedPayload{FS: files, failListing: tc.failListing}
			if errors.Is(tc.want, context.Canceled) {
				source.cancel = cancel
			}
			bag, err := bagit.Open(source)
			assert.NilError(t, err)
			report, err := profile.ValidateAllWithReport(ctx, bag, profile.ValidationOptions{MaxIssues: 1}, first, second)
			assert.ErrorIs(t, err, tc.want)
			assert.Assert(t, !report.Complete)
			assert.Assert(t, !report.OK())
			assert.Equal(t, len(report.Failures), 1)
			assert.Equal(t, report.Failures[0].Count, 1)
		})
	}
}

func TestProfilePreflightCollectsBothIssues(t *testing.T) {
	p := testProfile(t, `,"Accept-BagIt-Version":["0.97"],"Serialization":"required","Accept-Serialization":["application/zip"],"Data-Empty":true`)
	// Neither metadata nor the payload is accessible. The failed preflight
	// should still report both decisions and stop before checking those rules.
	bag, err := bagit.Open(fstest.MapFS{"bagit.txt": {Data: []byte(declaration)}})
	assert.NilError(t, err)
	err = p.Validate(t.Context(), bag, profile.ValidationOptions{MaxIssues: 1})
	failure, ok := errors.AsType[*profile.ValidationError](err)
	assert.Assert(t, ok)
	assert.Equal(t, failure.Count, 2)
	assert.Equal(t, len(failure.Issues), 1)
	assert.Equal(t, failure.Issues[0].Rule, "Accept-BagIt-Version")
	assert.Equal(t, failure.Issues[0].Code, profile.CodeNotAllowed)
}
