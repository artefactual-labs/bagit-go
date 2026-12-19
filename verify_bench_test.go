package bagit_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"go.artefactual.dev/bagit"
)

func BenchmarkVerify(b *testing.B) {
	for _, inventory := range []struct {
		name  string
		files int
		size  int
	}{
		{name: "small-files", files: 1000, size: 128},
		{name: "large-files", files: 4, size: 4 << 20},
		{name: "many-empty-files", files: 25_000},
	} {
		for _, algorithms := range []int{1, 2} {
			b.Run(fmt.Sprintf("%s/%d-digests", inventory.name, algorithms), func(b *testing.B) {
				bag := benchmarkBag(b, inventory.files, inventory.size, algorithms)
				b.ReportAllocs()
				b.SetBytes(int64(inventory.files * inventory.size))
				for b.Loop() {
					if err := bag.Verify(b.Context()); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(inventory.files)*float64(b.N)/b.Elapsed().Seconds(), "files/s")
			})
		}
	}
}

// BenchmarkVerifyInventory makes large memory measurements opt-in. The
// in-memory fixture must fit in memory alongside the verification index.
func BenchmarkVerifyInventory(b *testing.B) {
	value := os.Getenv("BAGIT_BENCH_FILES")
	if value == "" {
		b.Skip("set BAGIT_BENCH_FILES to the number of empty payload files")
	}
	count, err := strconv.Atoi(value)
	if err != nil || count <= 0 {
		b.Fatal("BAGIT_BENCH_FILES must be a positive integer")
	}
	bag := benchmarkBag(b, count, 0, 2)
	// Drop scratch space from constructing the synthetic manifests.
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	b.ReportAllocs()
	for b.Loop() {
		if err := bag.Verify(b.Context()); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(count)*float64(b.N)/b.Elapsed().Seconds(), "files/s")
	b.ReportMetric(float64(before.HeapAlloc), "heap-before-B")
}

func BenchmarkCheckCompleteness(b *testing.B) {
	const fileCount = 25_000
	for _, setup := range []struct {
		name    string
		version string
	}{
		{name: "per-manifest", version: "1.0"},
		{name: "combined", version: "0.97"},
	} {
		b.Run(setup.name, func(b *testing.B) {
			files := benchmarkFiles(fileCount, 0, 2)
			files["bagit.txt"].Data = fmt.Appendf(nil, "BagIt-Version: %s\nTag-File-Character-Encoding: UTF-8\n", setup.version)
			bag, err := bagit.Open(files)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			for b.Loop() {
				if err := bag.CheckCompleteness(b.Context()); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(fileCount*float64(b.N)/b.Elapsed().Seconds(), "files/s")
		})
	}
}

func BenchmarkReadManifests(b *testing.B) {
	const fileCount = 25_000
	bag := benchmarkBag(b, fileCount, 0, 2)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := bag.Manifests(b.Context()); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(2*fileCount*float64(b.N)/b.Elapsed().Seconds(), "entries/s")
}

func BenchmarkCheckPayloadOxum(b *testing.B) {
	const fileCount = 25_000
	files := benchmarkFiles(fileCount, 128, 1)
	files["bag-info.txt"] = &fstest.MapFile{Data: fmt.Appendf(nil, "Payload-Oxum: %d.%d\n", fileCount*128, fileCount)}
	bag, err := bagit.Open(files)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := bag.CheckPayloadOxum(b.Context()); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(fileCount*float64(b.N)/b.Elapsed().Seconds(), "files/s")
}

func BenchmarkDirectoryBag(b *testing.B) {
	const fileCount, fileSize = 256, 16 << 10
	source, err := fs.Sub(benchmarkFiles(fileCount, fileSize, 1), "data")
	if err != nil {
		b.Fatal(err)
	}
	directory := filepath.Join(b.TempDir(), "bag")
	options := bagit.CreateOptions{Algorithms: []string{"sha256", "sha512"}}
	if err := bagit.Create(b.Context(), source, directory, options); err != nil {
		b.Fatal(err)
	}
	bag := openBenchmarkDirectory(b, directory)

	b.Run("verify", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(fileCount * fileSize)
		for b.Loop() {
			if err := bag.Verify(b.Context()); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("create", func(b *testing.B) {
		payload, err := bag.Payload()
		if err != nil {
			b.Fatal(err)
		}
		benchmarkBagOutput(b, fileCount*fileSize, func(destination string) error {
			return bagit.Create(b.Context(), payload, destination, options)
		})
	})
	b.Run("extract-payload", func(b *testing.B) {
		benchmarkBagOutput(b, fileCount*fileSize, func(destination string) error {
			return bag.ExtractPayload(b.Context(), destination)
		})
	})
	b.Run("update-metadata", func(b *testing.B) {
		benchmarkUpdateMetadata(b, bag, directory, fileCount*fileSize)
	})
}

func benchmarkBagOutput(b *testing.B, size int64, write func(string) error) {
	b.Helper()
	destination := filepath.Join(b.TempDir(), "output")
	b.ReportAllocs()
	b.SetBytes(size)
	for b.Loop() {
		if err := write(destination); err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		if err := os.RemoveAll(destination); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
	}
}

func benchmarkBag(b *testing.B, count, size, algorithms int) *bagit.Bag {
	b.Helper()
	bag, err := bagit.Open(benchmarkFiles(count, size, algorithms))
	if err != nil {
		b.Fatal(err)
	}
	return bag
}

func benchmarkFiles(count, size, algorithms int) fstest.MapFS {
	payload := bytes.Repeat([]byte{0xa5}, size)
	sha256Sum, sha512Sum := sha256.Sum256(payload), sha512.Sum512(payload)
	files := fstest.MapFS{"bagit.txt": {Data: []byte(declaration)}}
	var sha256Manifest, sha512Manifest []byte
	for index := range count {
		name := fmt.Sprintf("data/file-%08d.bin", index)
		files[name] = &fstest.MapFile{Data: payload}
		sha256Manifest = fmt.Appendf(sha256Manifest, "%x %s\n", sha256Sum, name)
		if algorithms == 2 {
			sha512Manifest = fmt.Appendf(sha512Manifest, "%x %s\n", sha512Sum, name)
		}
	}
	files["manifest-sha256.txt"] = &fstest.MapFile{Data: sha256Manifest}
	if algorithms == 2 {
		files["manifest-sha512.txt"] = &fstest.MapFile{Data: sha512Manifest}
	}
	return files
}

func BenchmarkVerifyWorkers(b *testing.B) {
	const fileCount = 128
	for _, setup := range []struct {
		name  string
		delay time.Duration
	}{
		{name: "in-memory"},
		{name: "slow-open", delay: time.Millisecond},
	} {
		for _, workers := range []int{1, 4} {
			b.Run(fmt.Sprintf("%s/%d-workers", setup.name, workers), func(b *testing.B) {
				source := delayedOpenFS{FS: benchmarkFiles(fileCount, 128, 2), delay: setup.delay}
				bag, err := bagit.OpenWithOptions(source, bagit.OpenOptions{VerificationWorkers: workers})
				if err != nil {
					b.Fatal(err)
				}
				b.ReportAllocs()
				for b.Loop() {
					if err := bag.Verify(b.Context()); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(fileCount*float64(b.N)/b.Elapsed().Seconds(), "files/s")
			})
		}
	}
}

type delayedOpenFS struct {
	fs.FS
	delay time.Duration
}

func (s delayedOpenFS) Open(name string) (fs.File, error) {
	if s.delay != 0 && strings.HasPrefix(name, "data/") {
		time.Sleep(s.delay)
	}
	return s.FS.Open(name)
}
