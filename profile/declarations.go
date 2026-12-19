package profile

import (
	"context"
	"fmt"
	"io/fs"

	"golang.org/x/text/cases"

	"go.artefactual.dev/bagit"
)

// Use the same Unicode case folding for discovery, rule names in Bag-Info,
// and validation. Profile identifiers themselves are compared verbatim.
var (
	labelKey      = cases.Fold().String
	identifierKey = labelKey(identifierLabel)
)

// DeclaredIdentifiers returns the distinct profile identifiers in metadata
// order. Labels use Unicode case folding. Identifier values match exactly.
// The caller chooses which identifiers to resolve and where to load their
// documents.
func DeclaredIdentifiers(ctx context.Context, bag *bagit.Bag) ([]string, error) {
	if bag == nil {
		return nil, fmt.Errorf("%w: missing bag", fs.ErrInvalid)
	}
	fields, err := bag.Metadata(ctx)
	if err != nil {
		return nil, err
	}
	var identifiers []string
	seen := make(map[string]bool)
	for _, field := range fields {
		if labelKey(field.Label) == identifierKey && !seen[field.Value] {
			identifiers = append(identifiers, field.Value)
			seen[field.Value] = true
		}
	}
	return identifiers, ctx.Err()
}
