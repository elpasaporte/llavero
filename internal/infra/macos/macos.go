// Package macos keeps secrets on this Mac: it seals them with a key in the
// Secure Enclave and stores the result in the login keychain, through
// Security.framework. On any other system every call returns ErrUnsupported.
package macos

import (
	"errors"
	"fmt"
)

// errSecItemNotFound is the OSStatus Security.framework returns for an item
// or a key that does not exist.
const errSecItemNotFound = -25300

var (
	// ErrNotFound is returned for a keychain item or a key that does not exist.
	ErrNotFound = errors.New("not found")
	// ErrUnsupported is returned on a system that is not macOS.
	ErrUnsupported = errors.New("llavero works only on macOS, where the Secure Enclave and the keychain are")
)

// StatusError is a Security.framework failure: its OSStatus and, when the
// framework gave one, its description.
type StatusError struct {
	Op     string
	Status int
	Detail string
}

// Error reports the operation, the status and the detail.
func (e *StatusError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("%s: %s (OSStatus %d)", e.Op, e.Detail, e.Status)
	}

	return fmt.Sprintf("%s: OSStatus %d", e.Op, e.Status)
}

// Item is a generic password of the login keychain as llavero stores it.
type Item struct {
	// Data is what the item holds: for llavero, sealed bytes.
	Data []byte
	// Kind is the item's kind attribute: for llavero, the label of the
	// Secure Enclave key that sealed Data.
	Kind string
}

func statusErr(op string, status int, detail string) error {
	if status == errSecItemNotFound {
		return fmt.Errorf("%s: %w", op, ErrNotFound)
	}

	return &StatusError{Op: op, Status: status, Detail: detail}
}
