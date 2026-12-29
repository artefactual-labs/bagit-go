package bagit

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"slices"
	"strings"

	"golang.org/x/text/unicode/norm"
)

// bagRoot is a sorted directory listing for one operation. Read standard
// files only by their exact stored names, even on case-insensitive volumes.
type bagRoot []fs.DirEntry

func (root bagRoot) entry(name string) fs.DirEntry {
	i, ok := slices.BinarySearchFunc(root, name, func(entry fs.DirEntry, name string) int {
		return strings.Compare(entry.Name(), name)
	})
	if !ok {
		return nil
	}
	return root[i]
}

func (root bagRoot) manifests() (payload, tags []string) {
	for _, entry := range root {
		name := entry.Name()
		if _, ok := manifestAlgorithm(name, "manifest-"); ok {
			payload = append(payload, name)
		}
		if _, ok := manifestAlgorithm(name, "tagmanifest-"); ok {
			tags = append(tags, name)
		}
	}
	return payload, tags
}

func (root bagRoot) payload(fsys fs.FS) (fs.FS, error) {
	entry := root.entry("data")
	if entry == nil {
		return nil, problem("data", 0, errors.Join(ErrInvalidBag, fs.ErrNotExist), "missing payload directory")
	}
	if !entry.IsDir() {
		return nil, problem("data", 0, ErrInvalidBag, "expected a directory")
	}
	return fs.Sub(fsys, "data")
}

func (root bagRoot) requireRegular(name string) error {
	entry := root.entry(name)
	if entry == nil {
		return problem(name, 0, errors.Join(ErrInvalidBag, fs.ErrNotExist), "missing tag file")
	}
	if !entry.Type().IsRegular() {
		return problem(name, 0, ErrInvalidBag, "expected a regular file")
	}
	return nil
}

func (f bagFormat) metadataName() string {
	switch f.Version {
	case "0.93", "0.94", "0.95":
		return "package-info.txt"
	default:
		return "bag-info.txt"
	}
}

// Only normalized algorithm names identify manifests (RFC 8493 section 2.4).
// The reader still needs to report unsupported algorithms.
func manifestAlgorithm(name, prefix string) (string, bool) {
	stem, ok := strings.CutPrefix(name, prefix)
	if !ok {
		return "", false
	}
	algorithm, ok := strings.CutSuffix(stem, ".txt")
	if !ok || algorithm == "" {
		return "", false
	}
	for _, c := range algorithm {
		if 'a' <= c && c <= 'z' || '0' <= c && c <= '9' {
			continue
		}
		return "", false
	}
	return algorithm, true
}

func manifestAlgorithms(names []string, prefix string) []string {
	var result []string
	for _, name := range names {
		if algorithm, ok := manifestAlgorithm(name, prefix); ok {
			result = append(result, algorithm)
		}
	}
	return result
}

// payloadPaths indexes the stored payload names. Most bags only need exact lookups.
type payloadPaths struct {
	exact      map[string]struct{}
	normalized map[string][]string
}

func (p *payloadPaths) match(name string) (string, error) {
	if _, ok := p.exact[name]; ok {
		return name, nil
	}
	if p.normalized == nil {
		p.normalized = make(map[string][]string, len(p.exact))
		for path := range p.exact {
			key := norm.NFC.String(path)
			p.normalized[key] = append(p.normalized[key], path)
		}
	}
	matches := p.normalized[norm.NFC.String(name)]
	switch len(matches) {
	case 0:
		return "", nil
	case 1:
		return matches[0], nil
	default:
		slices.Sort(matches)
		return "", problem(name, 0, ErrAmbiguousPath, "ambiguous normalization matches %q", matches)
	}
}

// tagResolver looks up paths on demand so verification can skip unlisted tag files.
type tagResolver struct {
	fsys       fs.FS
	dirs       map[string][]fs.DirEntry
	normalized map[string]map[string][]fs.DirEntry
}

type tagPath struct {
	name  string
	entry fs.DirEntry
}

func (r *tagResolver) match(ctx context.Context, name string) (string, error) {
	top, _, _ := strings.Cut(name, "/")
	_, tagManifest := manifestAlgorithm(top, "tagmanifest-")
	if top == "data" || tagManifest {
		return "", problem(name, 0, ErrInvalidBag, "%q is not an allowed tag file", name)
	}
	matches, err := r.find(ctx, name, false)
	if err != nil {
		return "", err
	}
	if len(matches) == 0 {
		matches, err = r.find(ctx, name, true)
		if err != nil {
			return "", err
		}
	}
	switch len(matches) {
	case 0:
		return "", nil
	case 1:
		match := matches[0]
		if !match.entry.Type().IsRegular() {
			return "", problem(match.name, 0, ErrInvalidBag, "expected a regular file")
		}
		return match.name, nil
	default:
		return "", problem(name, 0, ErrAmbiguousPath, "ambiguous normalization matches %q and %q", matches[0].name, matches[1].name)
	}
}

// find retains matching directory branches until it can compare full paths.
func (r *tagResolver) find(ctx context.Context, name string, normalized bool) ([]tagPath, error) {
	parents := []tagPath{{name: "."}}
	var matches []tagPath
	for component := range strings.SplitSeq(name, "/") {
		matches = matches[:0]
		for _, parent := range parents {
			if parent.entry != nil && !parent.entry.IsDir() {
				continue
			}
			entries, err := r.readDir(ctx, parent.name)
			if err != nil {
				return nil, err
			}
			if normalized {
				matches, err = r.appendNormalizedMatches(ctx, matches, parent.name, component, entries)
				if err != nil {
					return nil, err
				}
				continue
			}
			if entry := bagRoot(entries).entry(component); entry != nil {
				matches = append(matches, tagPath{name: path.Join(parent.name, component), entry: entry})
			}
		}
		if len(matches) == 0 {
			return nil, nil
		}
		parents, matches = matches, parents
	}
	return parents, nil
}

func (r *tagResolver) appendNormalizedMatches(ctx context.Context, matches []tagPath, parent, component string, entries []fs.DirEntry) ([]tagPath, error) {
	key := norm.NFC.String(component)
	index, visited := r.normalized[parent]
	if !visited {
		if r.normalized == nil {
			r.normalized = make(map[string]map[string][]fs.DirEntry)
		}
		// A nil index records the first fallback. Build it on the next one.
		r.normalized[parent] = nil
		for _, entry := range entries {
			if name := entry.Name(); fs.ValidPath(name) && norm.NFC.String(name) == key {
				matches = append(matches, tagPath{name: path.Join(parent, name), entry: entry})
			}
		}
		return matches, nil
	}
	if index == nil {
		index = make(map[string][]fs.DirEntry, len(entries))
		for _, entry := range entries {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if name := entry.Name(); fs.ValidPath(name) {
				key := norm.NFC.String(name)
				index[key] = append(index[key], entry)
			}
		}
		r.normalized[parent] = index
	}
	for _, entry := range index[key] {
		matches = append(matches, tagPath{name: path.Join(parent, entry.Name()), entry: entry})
	}
	return matches, nil
}

func (r *tagResolver) readDir(ctx context.Context, name string) ([]fs.DirEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if entries, ok := r.dirs[name]; ok {
		return entries, nil
	}
	entries, err := fs.ReadDir(r.fsys, name)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.dirs[name] = entries
	return entries, nil
}
