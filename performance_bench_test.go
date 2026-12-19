package bagit_test

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"go.artefactual.dev/bagit"
)

func BenchmarkSnapshotForUpdate(b *testing.B) {
	for _, setup := range []struct {
		name string
		oxum bool
	}{
		{name: "10000-with-oxum", oxum: true},
		{name: "10000-without-oxum"},
	} {
		b.Run(setup.name, func(b *testing.B) {
			const count = 10_000
			files := benchmarkFiles(count, 128, 2)
			if setup.oxum {
				files["bag-info.txt"] = &fstest.MapFile{Data: fmt.Appendf(nil, "Payload-Oxum: %d.%d\n", count*128, count)}
			}
			directory := b.TempDir()
			if err := os.CopyFS(directory, files); err != nil {
				b.Fatal(err)
			}
			bag := openBenchmarkDirectory(b, directory)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := bag.SnapshotForUpdate(b.Context()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkUpdateMetadata(b *testing.B) {
	for _, setup := range []struct {
		name  string
		files int
		size  int
	}{
		{name: "1000-small", files: 1000, size: 128},
		{name: "4-large", files: 4, size: 4 << 20},
	} {
		b.Run(setup.name, func(b *testing.B) {
			directory := b.TempDir()
			files := benchmarkFiles(setup.files, setup.size, 2)
			files["bag-info.txt"] = &fstest.MapFile{Data: []byte("External-Identifier: original\n")}
			var tagManifest []byte
			for _, name := range []string{"bagit.txt", "bag-info.txt", "manifest-sha256.txt", "manifest-sha512.txt"} {
				tagManifest = fmt.Appendf(tagManifest, "%x %s\n", sha256.Sum256(files[name].Data), name)
			}
			files["tagmanifest-sha256.txt"] = &fstest.MapFile{Data: tagManifest}
			if err := os.CopyFS(directory, files); err != nil {
				b.Fatal(err)
			}
			bag := openBenchmarkDirectory(b, directory)
			benchmarkUpdateMetadata(b, bag, directory, int64(setup.files*setup.size))
		})
	}
}

func benchmarkUpdateMetadata(b *testing.B, bag *bagit.Bag, directory string, payloadBytes int64) {
	b.Helper()
	baseline, err := bag.SnapshotForUpdate(b.Context())
	if err != nil {
		b.Fatal(err)
	}
	options := bagit.UpdateOptions{
		Metadata: []bagit.MetadataField{{Label: "External-Identifier"}},
	}
	values := []string{"revision-a", "revision-b"}
	next := 0
	b.ReportAllocs()
	b.SetBytes(payloadBytes)
	for b.Loop() {
		options.Metadata[0].Value = values[next]
		if err := baseline.Update(b.Context(), directory, bagit.Changes{}, options); err != nil {
			b.Fatal(err)
		}
		next = 1 - next
	}
}

func BenchmarkCheckCompletenessTagPaths(b *testing.B) {
	for _, setup := range []struct {
		name     string
		files    int
		fallback int
	}{
		{name: "1000-exact", files: 1000},
		{name: "1000-one-fallback", files: 1000, fallback: 1},
		{name: "1000-all-fallback", files: 1000, fallback: 1000},
		{name: "8-all-fallback", files: 8, fallback: 8},
	} {
		b.Run(setup.name, func(b *testing.B) {
			files := benchmarkFiles(1, 0, 1)
			const payloadManifest = "manifest-sha256.txt"
			tagManifest := fmt.Appendf(nil, "%x %s\n", sha256.Sum256(files[payloadManifest].Data), payloadManifest)
			sum := sha256.Sum256(nil)
			for index := range setup.files {
				path := fmt.Sprintf("metadata/e\u0301-%04d.txt", index)
				files[path] = &fstest.MapFile{}
				if index < setup.fallback {
					path = strings.Replace(path, "e\u0301", "é", 1)
				}
				tagManifest = fmt.Appendf(tagManifest, "%x %s\n", sum, path)
			}
			files["tagmanifest-sha256.txt"] = &fstest.MapFile{Data: tagManifest}
			bag, err := bagit.Open(files)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			if err := bag.CheckCompleteness(b.Context()); err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				if err := bag.CheckCompleteness(b.Context()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func openBenchmarkDirectory(b *testing.B, directory string) *bagit.Bag {
	b.Helper()
	root, err := os.OpenRoot(directory)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := root.Close(); err != nil {
			b.Error(err)
		}
	})
	bag, err := bagit.Open(root.FS())
	if err != nil {
		b.Fatal(err)
	}
	return bag
}
