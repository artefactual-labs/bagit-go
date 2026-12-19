package bagit

import (
	"cmp"
	"context"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"sync"
)

// ReportOptions selects the work and detail of [Bag.VerifyWithReport].
type ReportOptions struct {
	// CompletenessOnly skips checksums and never reads payload contents.
	CompletenessOnly bool
	// MaxExamples limits the examples in each category. Zero retains all.
	// Counts are exact regardless of the limit.
	MaxExamples int
}

// Findings contains the total count and a deterministic sample of problems.
type Findings[T any] struct {
	Count    int
	Examples []T
}

// ManifestGap identifies a file omitted from a particular required listing.
type ManifestGap struct {
	Manifest string
	Path     string
}

// OxumMismatch compares the recorded Payload-Oxum with the local inventory.
type OxumMismatch struct {
	Expected PayloadOxum
	Actual   PayloadOxum
}

// VerificationReport describes the completed checks. Paths are bag-relative.
type VerificationReport struct {
	// Missing counts distinct absent paths referenced by manifests or a
	// BagIt 1.0 fetch.txt. Unexpected counts distinct local payload paths
	// lacking the required coverage, including partially listed files when
	// every manifest must cover the payload.
	Missing    Findings[string]
	Unexpected Findings[string]
	// MissingEntries counts required (manifest, path) pairs. A payload
	// path may occur in both Unexpected and MissingEntries. Under combined
	// coverage no particular manifest is required except for fetch targets
	// in BagIt 1.0. Tag manifests may also omit required payload manifests.
	MissingEntries Findings[ManifestGap]
	// Oxum is nil when Payload-Oxum is absent or matches.
	Oxum *OxumMismatch
	// Mismatches counts each failing checksum, including tag checksums.
	Mismatches       Findings[ChecksumError]
	ChecksumsChecked bool
}

// OK reports whether all requested checks passed. A completeness-only
// report cannot establish fixity.
func (r *VerificationReport) OK() bool {
	return r != nil && r.Oxum == nil && r.Missing.Count == 0 &&
		r.Unexpected.Count == 0 && r.MissingEntries.Count == 0 && r.Mismatches.Count == 0
}

// VerifyWithReport checks all available listed files even when the inventory
// or recorded Oxum differs. Inspect [VerificationReport.OK] after a nil error.
// A malformed bag that prevents comparison, an unsupported feature, an I/O
// failure, or cancellation returns a nil report and an error. Use [Bag.Verify]
// for a first-error verdict.
func (b *Bag) VerifyWithReport(ctx context.Context, opts ReportOptions) (*VerificationReport, error) {
	if opts.MaxExamples < 0 {
		return nil, fmt.Errorf("%w: negative example limit", fs.ErrInvalid)
	}
	result := &VerificationReport{ChecksumsChecked: !opts.CompletenessOnly}
	r := &reportBuilder{
		result: result, limit: opts.MaxExamples,
		missing: make(map[string]struct{}), unexpected: make(map[string]struct{}),
		outstanding: make(map[string]struct{}),
	}
	var err error
	if opts.CompletenessOnly {
		_, err = b.check(ctx, readForInspection, r)
	} else {
		err = b.verify(ctx, r)
	}
	if err != nil {
		return nil, err
	}
	result.Missing = pathFindings(r.missing, r.limit)
	result.Unexpected = pathFindings(r.unexpected, r.limit)
	if r.limit == 0 {
		slices.SortFunc(result.Mismatches.Examples, compareMismatch)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

type reportBuilder struct {
	result              *VerificationReport
	limit               int
	missing, unexpected map[string]struct{}
	outstanding         map[string]struct{}
	mu                  sync.Mutex // Only checksum workers report concurrently.
}

func pathFindings(paths map[string]struct{}, limit int) Findings[string] {
	result := Findings[string]{Count: len(paths), Examples: sortedKeys(paths)}
	if limit > 0 && len(result.Examples) > limit {
		result.Examples = slices.Clone(result.Examples[:limit])
	}
	return result
}

func (r *reportBuilder) gap(manifest, path string) {
	if _, missing := r.outstanding[path]; !missing && strings.HasPrefix(path, "data/") {
		r.unexpected[path] = struct{}{}
	}
	if manifest == "" {
		// Only the union of manifests was required.
		return
	}
	gaps := &r.result.MissingEntries
	gaps.Count++
	if r.limit == 0 || gaps.Count <= r.limit {
		gaps.Examples = append(gaps.Examples, ManifestGap{Manifest: manifest, Path: path})
	}
}

func compareMismatch(a, b ChecksumError) int {
	return cmp.Or(strings.Compare(a.Path, b.Path), strings.Compare(a.Manifest, b.Manifest))
}

// Keep only the first limit mismatches in path order, even if a later
// path finishes first. Successful checks never take this lock.
func (r *reportBuilder) mismatch(issue ChecksumError) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := &r.result.Mismatches
	m.Count++
	if r.limit == 0 {
		m.Examples = append(m.Examples, issue)
		return
	}
	i, _ := slices.BinarySearchFunc(m.Examples, issue, compareMismatch)
	if i == r.limit {
		return
	}
	if len(m.Examples) == r.limit {
		m.Examples = m.Examples[:r.limit-1]
	}
	m.Examples = slices.Insert(m.Examples, i, issue)
}
