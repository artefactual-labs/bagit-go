package bagit

import (
	"context"
	"io/fs"
	"slices"
	"strings"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// PathConflict lists bag-relative paths with the same spelling after
// Unicode case folding and NFC normalization. An empty Manifest identifies
// paths found in the filesystem. Otherwise Paths contains the decoded
// filenames in the named manifest.
type PathConflict struct {
	Manifest string
	Paths    []string
}

// PathConflicts checks the stored names of files and directories, then the
// names within each manifest, without reading payload contents. The result is
// ordered by manifest and path. These portability warnings do not determine
// bag validity or predict the lookup rules of a particular destination.
func (b *Bag) PathConflicts(ctx context.Context) ([]PathConflict, error) {
	reader, err := b.reader(ctx, readForInspection)
	if err != nil {
		return nil, err
	}
	groups := make(pathGroups)
	err = fs.WalkDir(b.fsys, ".", func(name string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if !fs.ValidPath(name) || strings.ContainsRune(name, 0) {
			return problem(name, 0, ErrInvalidSourcePath, "invalid source path")
		}
		if name != "." {
			groups.add(name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	result := groups.conflicts("")
	payload, tags := reader.root.manifests()
	seen := make(map[string]string)
	for _, name := range slices.Concat(payload, tags) {
		clear(groups)
		err := reader.scanManifest(ctx, manifestHeader(name), seen, func(entry ManifestEntry) error {
			groups.add(entry.Path)
			return nil
		})
		if err != nil {
			return nil, err
		}
		result = append(result, groups.conflicts(name)...)
	}
	return result, ctx.Err()
}

type pathGroups map[string][]string

var foldPath = cases.Fold()

func (g pathGroups) add(name string) {
	key := norm.NFC.String(foldPath.String(norm.NFC.String(name)))
	g[key] = append(g[key], name)
}

func (g pathGroups) conflicts(manifest string) []PathConflict {
	var conflicts []PathConflict
	for _, paths := range g {
		if len(paths) < 2 {
			continue
		}
		slices.Sort(paths)
		conflicts = append(conflicts, PathConflict{Manifest: manifest, Paths: paths})
	}
	slices.SortFunc(conflicts, func(a, b PathConflict) int {
		return strings.Compare(a.Paths[0], b.Paths[0])
	})
	return conflicts
}
