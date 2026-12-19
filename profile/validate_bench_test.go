package profile_test

import (
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"go.artefactual.dev/bagit"
	"go.artefactual.dev/bagit/profile"
)

const benchmarkFiles = 25_000

func benchmarkBag(b *testing.B, count int) *bagit.Bag {
	b.Helper()
	files := fstest.MapFS{
		"bagit.txt":    {Data: []byte(declaration)},
		"bag-info.txt": {Data: []byte("BagIt-Profile-Identifier: " + profileID + "\n")},
	}
	for i := range count {
		files["data/objects/"+strconv.Itoa(i)] = &fstest.MapFile{}
	}
	bag, err := bagit.Open(files)
	if err != nil {
		b.Fatal(err)
	}
	return bag
}

// Check the cost of a small number of requirements on a large payload.
func BenchmarkValidate(b *testing.B) {
	bag := benchmarkBag(b, benchmarkFiles)
	p, err := profile.Read(strings.NewReader(`{
		"BagIt-Profile-Info":{"BagIt-Profile-Identifier":"` + profileID + `"},
		"Payload-Files-Required":["data/objects/", "data/objects/42"]
	}`))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := p.Validate(b.Context(), bag, profile.ValidationOptions{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkValidateAllowlist(b *testing.B) {
	const count = 1000
	bag := benchmarkBag(b, count)
	for _, literals := range []int{0, 100, count} {
		b.Run("literals="+strconv.Itoa(literals), func(b *testing.B) {
			var patterns []string
			for i := range literals {
				patterns = append(patterns, strconv.Quote("data/objects/"+strconv.Itoa(i)))
			}
			if literals < count {
				patterns = append(patterns, `"data/objects/*"`)
			}
			p, err := profile.Read(strings.NewReader(`{
				"BagIt-Profile-Info":{"BagIt-Profile-Identifier":"` + profileID + `"},
				"Payload-Files-Allowed":[` + strings.Join(patterns, ",") + `]
			}`))
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := p.Validate(b.Context(), bag, profile.ValidationOptions{}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Every payload file violates the allowlist. Measure the cost of retaining
// all findings and of collecting a small sample with an exact total.
func BenchmarkValidateAllWithReport(b *testing.B) {
	bag := benchmarkBag(b, benchmarkFiles)
	p, err := profile.Read(strings.NewReader(`{
		"BagIt-Profile-Info":{"BagIt-Profile-Identifier":"` + profileID + `"},
		"Payload-Files-Allowed":[]
	}`))
	if err != nil {
		b.Fatal(err)
	}
	for _, limit := range []int{0, 10} {
		b.Run("MaxIssues="+strconv.Itoa(limit), func(b *testing.B) {
			opts := profile.ValidationOptions{MaxIssues: limit}
			b.ReportAllocs()
			for b.Loop() {
				report, err := profile.ValidateAllWithReport(b.Context(), bag, opts, p)
				if err != nil {
					b.Fatal(err)
				}
				if len(report.Failures) != 1 || report.Failures[0].Count != benchmarkFiles {
					b.Fatal("incorrect violation count")
				}
			}
		})
	}
}
