package bagit

import (
	"errors"
	"fmt"
)

var (
	// ErrInvalidBag identifies malformed or incomplete contents or a checksum mismatch.
	ErrInvalidBag = errors.New("invalid BagIt package")
	// ErrUnsupportedVersion identifies a version the operation does not support.
	ErrUnsupportedVersion = errors.New("unsupported BagIt version")
	// ErrUnsupportedEncoding identifies an unsupported tag file encoding.
	ErrUnsupportedEncoding = errors.New("unsupported tag file encoding")
	// ErrUnsupportedAlgorithm identifies an unsupported checksum algorithm.
	ErrUnsupportedAlgorithm = errors.New("unsupported checksum algorithm")
	// ErrAmbiguousPath identifies a name collision or a path with multiple matches.
	ErrAmbiguousPath = errors.New("ambiguous path")
	// ErrInvalidSourcePath identifies a path the operation cannot accept or represent.
	ErrInvalidSourcePath = errors.New("invalid source path")
	// ErrMissingOxum is returned by CheckPayloadOxum when the field is absent.
	ErrMissingOxum = errors.New("Payload-Oxum is missing")
	// ErrTagFileTooLarge identifies a standard text tag exceeding the reader's
	// size limit. The limit is a local policy, independent of bag validity.
	ErrTagFileTooLarge = errors.New("tag file exceeds size limit")
)

// BagError identifies a bag problem and its location. Line is zero for a
// problem that does not concern a particular line.
type BagError struct {
	Path    string
	Line    int
	Kind    error
	Message string
}

func (e *BagError) Error() string {
	if e.Line != 0 {
		return fmt.Sprintf("%s:%d: %s", e.Path, e.Line, e.Message)
	}
	if e.Path != "" {
		return e.Path + ": " + e.Message
	}
	return e.Message
}

func (e *BagError) Unwrap() error { return e.Kind }

func problem(path string, line int, kind error, format string, args ...any) error {
	return &BagError{Path: path, Line: line, Kind: kind, Message: fmt.Sprintf(format, args...)}
}
