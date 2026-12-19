package bagit

import (
	"io/fs"
	"path"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/unicode/norm"
)

// creationSource checks one directory at a time, before copying or hashing
// its contents. Skip the extra index entirely for directories already in NFC.
type creationSource struct{ fs.FS }

func (s creationSource) ReadDir(dir string) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(s.FS, dir)
	if err != nil {
		return nil, err
	}
	var seen map[string]string
	for _, entry := range entries {
		name := entry.Name()
		key := norm.NFC.String(name)
		if key == name {
			continue
		}
		other := seen[key]
		if bagRoot(entries).entry(key) != nil {
			other = key
		}
		if other != "" {
			return nil, problem(path.Join(dir, name), 0, ErrAmbiguousPath,
				"name differs from %q only in Unicode normalization", other)
		}
		if seen == nil {
			seen = make(map[string]string)
		}
		seen[key] = name
	}
	return entries, nil
}

// Some decoders replace malformed input without reporting an error. Accept a
// replacement character only if it represents the original bytes.
func decodeStoredName(raw string, codec encoding.Encoding) (string, error) {
	decoded, err := codec.NewDecoder().String(raw)
	if err != nil || !utf8.ValidString(decoded) {
		return "", problem(raw, 0, ErrInvalidSourcePath, "cannot decode filename")
	}
	if strings.ContainsRune(decoded, utf8.RuneError) {
		roundTrip, err := codec.NewEncoder().String(decoded)
		if err != nil || roundTrip != raw {
			return "", problem(raw, 0, ErrInvalidSourcePath, "lossy filename decoding")
		}
	}
	return decoded, nil
}
