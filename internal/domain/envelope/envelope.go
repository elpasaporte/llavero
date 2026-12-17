// Package envelope frames the sealed bytes llavero stores, so that a later
// version can change the format and still read what this one wrote.
package envelope

import (
	"bytes"
	"errors"
)

// magic starts every envelope of format 1.
const magic = "llavero/1\n"

// ErrFormat is returned for bytes that are not an envelope llavero knows.
var ErrFormat = errors.New("not a llavero envelope of format 1")

// Wrap frames sealed bytes.
func Wrap(sealed []byte) []byte {
	return append([]byte(magic), sealed...)
}

// Unwrap returns the sealed bytes of an envelope.
func Unwrap(b []byte) ([]byte, error) {
	sealed, ok := bytes.CutPrefix(b, []byte(magic))
	if !ok || len(sealed) == 0 {
		return nil, ErrFormat
	}

	return sealed, nil
}
