package profile_test

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing/fstest"

	"go.artefactual.dev/bagit"
	"go.artefactual.dev/bagit/profile"
)

func ExampleProfile_Validate() {
	ctx := context.Background()
	const identifier = "https://example.org/deposit-profile"
	p, err := profile.ReadWithOptions(strings.NewReader(`{
		"BagIt-Profile-Info": {
			"BagIt-Profile-Identifier":"`+identifier+`",
			"BagIt-Profile-Version":"1.4.0",
			"Source-Organization":"Example repository",
			"External-Description":"Directory deposits",
			"Version":"1"
		},
		"Accept-BagIt-Version":["1.0"],
		"Serialization":"forbidden",
		"Manifests-Required":["sha512"],
		"Bag-Info":{"External-Identifier":{"required":true}}
	}`), profile.ReadOptions{Strict: true})
	if err != nil {
		panic(err)
	}
	const mediaType = "" // The deposit is a directory.
	if err := p.CheckSerialization(mediaType); err != nil {
		panic(err)
	}
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt":           {Data: []byte("BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n")},
		"bag-info.txt":        {Data: []byte("BagIt-Profile-Identifier: " + identifier + "\nExternal-Identifier: deposit-1\n")},
		"data":                {Mode: fs.ModeDir},
		"manifest-sha512.txt": {},
	})
	if err != nil {
		panic(err)
	}
	if err := p.Validate(ctx, bag, profile.ValidationOptions{SerializationMediaType: mediaType}); err != nil {
		panic(err)
	}
	if err := bag.Verify(ctx); err != nil {
		panic(err)
	}
	fmt.Println("Deposit accepted")
	// Output: Deposit accepted
}

func ExampleProfile_Requirements() {
	ctx := context.Background()
	p, err := profile.Read(strings.NewReader(`{
		"BagIt-Profile-Info":{
			"BagIt-Profile-Identifier":"https://example.org/deposit",
			"BagIt-Profile-Version":"1.4.0",
			"Source-Organization":"Repository",
			"External-Description":"Directory deposits",
			"Version":"1"
		},
		"Serialization":"forbidden",
		"Accept-BagIt-Version":["1.0"],
		"Manifests-Allowed":["sha256"],
		"Tag-Manifests-Allowed":[],
		"Bag-Info":{"External-Identifier":{"required":true}},
		"Payload-Files-Required":["data/README"]
	}`))
	if err != nil {
		panic(err)
	}
	if err := p.CheckDefinition(); err != nil {
		panic(err)
	}
	work, err := os.MkdirTemp("", "deposit-*")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(work) }()
	dir := filepath.Join(work, "bag")
	rules := p.Requirements()
	// Use SHA-256 when the profile leaves the choice to the depositor.
	algorithms := rules.RequiredPayloadAlgorithms
	if len(algorithms) == 0 {
		if allowed := rules.AllowedPayloadAlgorithms; allowed != nil && !slices.Contains(allowed, "sha256") {
			panic("profile excludes the depositor's default algorithm")
		}
		algorithms = []string{"sha256"}
	}
	// Write only required tag manifests. Nil would reuse the payload
	// algorithms, which would violate this profile's empty allowlist.
	tags := rules.RequiredTagAlgorithms
	if tags == nil {
		tags = []string{}
	}
	err = bagit.Create(ctx, fstest.MapFS{"README": {Data: []byte("Deposit 42")}}, dir, bagit.CreateOptions{
		Version:       "1.0",
		Algorithms:    algorithms,
		TagAlgorithms: tags,
		Metadata: []bagit.MetadataField{
			{Label: "BagIt-Profile-Identifier", Value: p.Identifier()},
			{Label: "External-Identifier", Value: "deposit-42"},
		},
	})
	if err != nil {
		panic(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		panic(err)
	}
	defer func() { _ = root.Close() }()
	bag, err := bagit.Open(root.FS())
	if err != nil {
		panic(err)
	}
	if err := p.Validate(ctx, bag, profile.ValidationOptions{}); err != nil {
		panic(err)
	}
	if err := bag.Verify(ctx); err != nil {
		panic(err)
	}
	fmt.Println("Created a conforming deposit")
	// Output: Created a conforming deposit
}

func ExampleValidateAllWithReport() {
	const identifier = "https://example.org/deposit"
	p, err := profile.Read(strings.NewReader(`{
		"BagIt-Profile-Info":{"BagIt-Profile-Identifier":"` + identifier + `"},
		"Bag-Info":{"External-Identifier":{"required":true}},
		"Tag-Files-Required":["catalog.txt"]
	}`))
	if err != nil {
		panic(err)
	}
	bag, err := bagit.Open(fstest.MapFS{
		"bagit.txt":           {Data: []byte("BagIt-Version: 1.0\nTag-File-Character-Encoding: UTF-8\n")},
		"bag-info.txt":        {Data: []byte("BagIt-Profile-Identifier: " + identifier + "\n")},
		"manifest-sha512.txt": {},
		"data":                {Mode: fs.ModeDir},
	})
	if err != nil {
		panic(err)
	}

	// Retain the first issue for each profile and count all violations.
	opts := profile.ValidationOptions{MaxIssues: 1}
	report, err := profile.ValidateAllWithReport(context.Background(), bag, opts, p)
	if err != nil {
		panic(err)
	}
	fmt.Println("Conforms", report.OK())
	for _, failure := range report.Failures {
		fmt.Println(failure.ProfileIdentifier, failure.Count)
		for _, issue := range failure.Issues {
			fmt.Println(issue.Rule, issue.Code, issue.Subject)
		}
	}
	// Output:
	// Conforms false
	// https://example.org/deposit 2
	// Bag-Info missing External-Identifier
}
