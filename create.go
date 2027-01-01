package bagit

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// CreateOptions controls how [Create] and [CreateInPlace] build and check a bag.
type CreateOptions struct {
	// Version defaults to BagIt 1.0. BagIt 0.97 is also supported.
	Version string
	// PathEscaping overrides the version's escaping rules for generated
	// manifests. A supplied fetch.txt must already use the selected rules.
	// When exchanging literal percent signs with bagit-python, select
	// [PathEscapingLineBreaksOnly] for both creation and reading. This
	// departs from RFC 8493 for BagIt 1.0.
	PathEscaping PathEscaping
	// Algorithms defaults to SHA-512. Names use manifest spelling such as sha256.
	Algorithms []string
	// TagAlgorithms selects tag manifest algorithms. Nil uses Algorithms, and
	// an empty, non-nil slice omits tag manifests.
	TagAlgorithms []string
	// Metadata supplies bag-info.txt fields. Payload-Oxum is generated.
	Metadata []MetadataField
	// TagFiles supplies optional tag files, rooted at the bag directory.
	// Keep this source stable and separate from any directory being packed
	// with [CreateInPlace].
	TagFiles fs.FS
	// VerifyPayload rereads the staged payload and verifies its checksums
	// before publishing the bag. By default, creation checks the manifests
	// against the checksums computed while packing. Only a second read can
	// detect a same-size change to a file after it was hashed.
	// Both modes check completeness and verify all listed tag checksums.
	VerifyPayload bool
}

type creationPlan struct {
	format            bagFormat
	payloadAlgorithms []string
	tagAlgorithms     []string
	metadata          []MetadataField
	tagFiles          fs.FS
	verifyPayload     bool
}

// Create packs a source filesystem into a new bag at destination. It computes
// checksums while copying and checks the working copy before moving it into
// place. Set opts.VerifyPayload to reread the copied files and verify their
// contents. Keep destination private until Create succeeds. An existing path
// is never replaced.
// Prefer a destination outside the source tree. If creation inside the source
// is interrupted, inspect and move aside any leftover .bagit-create-* working
// directory before retrying or its contents may become payload.
func Create(ctx context.Context, source fs.FS, destination string, opts CreateOptions) (err error) {
	if source == nil || destination == "" {
		return &fs.PathError{Op: "create", Path: destination, Err: fs.ErrInvalid}
	}
	plan, err := prepareCreation(opts)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	destination = filepath.Clean(destination)
	if _, err := os.Lstat(destination); err == nil {
		return &fs.PathError{Op: "create", Path: destination, Err: fs.ErrExist}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	parentPath := filepath.Dir(destination)
	work, err := os.MkdirTemp(parentPath, ".bagit-create-")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(work))
		}
	}()
	entries, err := stageCreation(ctx, source, work, plan)
	if err != nil {
		return err
	}
	parent, err := os.OpenRoot(parentPath)
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	return newDirectory(destination, func(*os.Root) error {
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return err
			}
			from := filepath.Join(filepath.Base(work), entry.Name())
			to := filepath.Join(filepath.Base(destination), entry.Name())
			if err := renameNew(parent, from, to); err != nil {
				return err
			}
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		return parent.Remove(filepath.Base(work))
	})
}

func stageCreation(ctx context.Context, source fs.FS, work string, plan creationPlan) (_ []fs.DirEntry, err error) {
	root, err := os.OpenRoot(work)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, root.Close()) }()
	if err := root.Mkdir("data", 0o700); err != nil {
		return nil, err
	}
	payload, oxum, err := copyForBag(ctx, source, root, "data/", plan.payloadAlgorithms)
	if err != nil {
		return nil, err
	}
	return plan.finish(ctx, root, payload, oxum)
}

func (plan creationPlan) finish(ctx context.Context, root *os.Root, payload fileDigests, oxum PayloadOxum) ([]fs.DirEntry, error) {
	tags := fileDigests{}
	if plan.tagFiles != nil {
		var err error
		tags, _, err = copyForBag(ctx, plan.tagFiles, root, "", plan.tagAlgorithms)
		if err != nil {
			return nil, err
		}
	}
	if err := plan.writeAndVerify(ctx, root, payload, tags, oxum); err != nil {
		return nil, err
	}
	return fs.ReadDir(root.FS(), ".")
}

func prepareCreation(opts CreateOptions) (creationPlan, error) {
	version := opts.Version
	if version == "" {
		version = "1.0"
	}
	if version != "1.0" && version != "0.97" {
		return creationPlan{}, problem("bagit.txt", 1, ErrUnsupportedVersion, "cannot create BagIt version %q", version)
	}
	if opts.PathEscaping > PathEscapingLineBreaksOnly {
		return creationPlan{}, fmt.Errorf("%w: unknown path escaping convention %d", fs.ErrInvalid, opts.PathEscaping)
	}
	payloadAlgorithms := opts.Algorithms
	if len(payloadAlgorithms) == 0 {
		payloadAlgorithms = []string{"sha512"}
	}
	payloadAlgorithms, err := creationAlgorithms(payloadAlgorithms)
	if err != nil {
		return creationPlan{}, err
	}
	tagAlgorithms := payloadAlgorithms
	if opts.TagAlgorithms != nil {
		tagAlgorithms, err = creationAlgorithms(opts.TagAlgorithms)
		if err != nil {
			return creationPlan{}, err
		}
	}
	plan := creationPlan{
		format: bagFormat{
			Version:      version,
			Encoding:     "UTF-8",
			encoding:     "utf-8",
			pathEscaping: opts.PathEscaping,
		},
		payloadAlgorithms: payloadAlgorithms,
		tagAlgorithms:     tagAlgorithms,
		metadata:          opts.Metadata,
		tagFiles:          opts.TagFiles,
		verifyPayload:     opts.VerifyPayload,
	}
	if _, err := plan.format.encodeMetadata(plan.metadata, PayloadOxum{}); err != nil {
		return creationPlan{}, err
	}
	return plan, nil
}

func creationAlgorithms(names []string) ([]string, error) {
	algorithms := slices.Clone(names)
	slices.Sort(algorithms)
	for i, algorithm := range algorithms {
		if i > 0 && algorithms[i-1] == algorithm {
			return nil, problem("", 0, ErrInvalidBag, "duplicate checksum algorithm %q", algorithm)
		}
		if checksumAlgorithm(algorithm) == 0 {
			return nil, problem("", 0, ErrUnsupportedAlgorithm, "unsupported checksum algorithm %q", algorithm)
		}
	}
	return algorithms, nil
}

type fileDigests map[string]map[string]string

func copyForBag(ctx context.Context, source fs.FS, root *os.Root, prefix string, algorithms []string) (fileDigests, PayloadOxum, error) {
	digests := make(fileDigests)
	var oxum PayloadOxum
	workingDir, err := root.Stat(".")
	if err != nil {
		return nil, oxum, err
	}
	copier := newChecksumCopier()
	err = fs.WalkDir(creationSource{source}, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() {
			isWorkDir, err := isOutputDirectory(entry, workingDir)
			if err != nil {
				return err
			}
			if isWorkDir {
				return fs.SkipDir
			}
		}
		if path == "." {
			if !entry.IsDir() {
				return problem(path, 0, ErrInvalidSourcePath, "expected a source directory")
			}
			return nil
		}
		if prefix == "" && reservedTagPath(path) {
			return problem(path, 0, ErrInvalidBag, "reserved tag path")
		}
		local, err := localPath(prefix + path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return makeDirectory(root, local)
		}
		if !entry.Type().IsRegular() {
			return problem(path, 0, ErrInvalidSourcePath, "expected a regular file")
		}
		out, err := createFile(root, local)
		if err != nil {
			return err
		}
		sum, size, copyErr := copier.hashFile(ctx, out, source, path, algorithms)
		if err := errors.Join(copyErr, out.Close()); err != nil {
			return err
		}
		digests[prefix+path] = sum
		return oxum.addFile(path, size)
	})
	return digests, oxum, err
}

func reservedTagPath(path string) bool {
	top, _, _ := strings.Cut(path, "/")
	switch top {
	case "bagit.txt", "bag-info.txt", "package-info.txt", "data":
		return true
	}
	_, payload := manifestAlgorithm(top, "manifest-")
	_, tag := manifestAlgorithm(top, "tagmanifest-")
	return payload || tag
}

func (plan creationPlan) writeAndVerify(ctx context.Context, root *os.Root, payload, tags fileDigests, oxum PayloadOxum) error {
	format := plan.format
	metadata, err := format.encodeMetadata(plan.metadata, oxum)
	if err != nil {
		return err
	}
	files := map[string][]byte{
		"bagit.txt":           format.encodeDeclaration(),
		format.metadataName(): metadata,
	}
	for _, algorithm := range plan.payloadAlgorithms {
		manifest, err := encodeManifest(format, payload, algorithm)
		if err != nil {
			return err
		}
		files["manifest-"+algorithm+".txt"] = manifest
	}
	for _, name := range sortedKeys(files) {
		if err := writeNewFile(ctx, root, name, files[name]); err != nil {
			return err
		}
		tags[name] = hashBytes(files[name], plan.tagAlgorithms)
	}
	for _, algorithm := range plan.tagAlgorithms {
		manifest, err := encodeManifest(format, tags, algorithm)
		if err != nil {
			return err
		}
		if err := writeNewFile(ctx, root, "tagmanifest-"+algorithm+".txt", manifest); err != nil {
			return err
		}
	}
	bag := &Bag{fsys: root.FS(), opts: OpenOptions{PathEscaping: format.pathEscaping}}
	if plan.verifyPayload {
		return bag.Verify(ctx)
	}
	result, err := bag.checkWithDigests(ctx, readForVerification, nil, payload)
	if err != nil {
		return err
	}
	return result.verifyChecksums(ctx, bag.fsys, 1, nil)
}

func (f bagFormat) encodeDeclaration() []byte {
	return fmt.Appendf(nil, "BagIt-Version: %s\nTag-File-Character-Encoding: %s\n", f.Version, f.Encoding)
}

func (f bagFormat) encodeMetadata(fields []MetadataField, oxum PayloadOxum) ([]byte, error) {
	var metadata []byte
	wroteOxum := false
	oxumValue := strconv.FormatUint(oxum.Bytes, 10) + "." + strconv.FormatUint(oxum.Files, 10)
	for _, field := range fields {
		if !utf8.ValidString(field.Label) || !utf8.ValidString(field.Value) ||
			field.Label == "" || strings.TrimSpace(field.Label) != field.Label ||
			strings.ContainsAny(field.Label, ":\r\n\x00") || strings.ContainsRune(field.Value, 0) {
			return nil, problem(f.metadataName(), 0, ErrInvalidBag, "invalid metadata field %q", field.Label)
		}
		if strings.EqualFold(field.Label, "Payload-Oxum") {
			if wroteOxum {
				continue
			}
			field.Value = oxumValue
			wroteOxum = true
		}
		value := lineEndings.Replace(field.Value)
		first, rest, more := strings.Cut(value, "\n")
		if f.legacy() && strings.TrimSpace(first) != first {
			return nil, problem(f.metadataName(), 0, ErrInvalidBag, "cannot preserve whitespace in %q", field.Label)
		}
		metadata = fmt.Appendf(metadata, "%s: %s\n", field.Label, first)
		// Continuation indentation is padding. Legacy readers also skip
		// whitespace-only lines, including an empty final continuation.
		for more {
			var line string
			line, rest, more = strings.Cut(rest, "\n")
			if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || f.legacy() && strings.TrimSpace(line) == "" {
				return nil, problem(f.metadataName(), 0, ErrInvalidBag, "cannot preserve continuation in %q", field.Label)
			}
			metadata = append(metadata, ' ')
			metadata = append(metadata, line...)
			metadata = append(metadata, '\n')
		}
	}
	if !wroteOxum {
		metadata = fmt.Appendf(metadata, "Payload-Oxum: %s\n", oxumValue)
	}
	return metadata, nil
}

func encodeManifest(format bagFormat, entries fileDigests, algorithm string) ([]byte, error) {
	var content []byte
	for _, path := range sortedKeys(entries) {
		digest := entries[path][algorithm]
		if digest == "" {
			continue
		}
		encoded, err := format.encodePath(path)
		if err != nil {
			return nil, err
		}
		content = fmt.Appendf(content, "%s  %s\n", digest, encoded)
	}
	return content, nil
}

func hashBytes(data []byte, algorithms []string) map[string]string {
	result := make(map[string]string, len(algorithms))
	for _, algorithm := range algorithms {
		h := checksumAlgorithm(algorithm).New()
		h.Write(data)
		result[algorithm] = hex.EncodeToString(h.Sum(nil))
	}
	return result
}

func writeNewFile(ctx context.Context, root *os.Root, name string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := createFile(root, name)
	if err != nil {
		return err
	}
	_, writeErr := file.Write(data)
	return errors.Join(writeErr, file.Close())
}
