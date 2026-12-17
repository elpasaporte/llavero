// Package name checks and builds the names llavero uses: the names of
// secrets, the uses of SSH keys, and the labels of Secure Enclave keys.
package name

import (
	"errors"
	"fmt"
	"regexp"
)

var (
	// ErrSecret is returned for a secret name that llavero does not accept.
	ErrSecret = errors.New("a secret name is 1 to 128 of a-z 0-9 . _ - / @ +, and starts with a letter or digit")
	// ErrUse is returned for an SSH key use that llavero does not accept.
	ErrUse = errors.New("an SSH key use is 1 to 32 of a-z 0-9 -, and starts with a letter or digit")

	secretRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._/@+-]{0,127}$`)
	useRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

// Personal is the use of the SSH key for GitHub and one's own hosts; its
// handle has OpenSSH's default name.
const Personal = "personal"

// Secret checks a secret name.
func Secret(s string) error {
	if !secretRE.MatchString(s) {
		return fmt.Errorf("%q: %w", s, ErrSecret)
	}

	return nil
}

// Use checks the use of an SSH key ("personal", or a company such as "baly").
func Use(s string) error {
	if !useRE.MatchString(s) {
		return fmt.Errorf("%q: %w", s, ErrUse)
	}

	return nil
}

// SecretKeyLabel is the label of the Secure Enclave key that seals the
// secrets of host.
func SecretKeyLabel(host string) string {
	return "llavero " + host
}

// SSHKeyLabel is the label of the Secure Enclave key for one SSH use on host.
func SSHKeyLabel(use, host string) string {
	return "ssh " + use + " " + host
}

// SSHHandleFile is the file name in ~/.ssh of the handle for use:
// id_ecdsa_sk for the personal key, which ssh offers by default, and
// <use>_ecdsa_sk for the others.
func SSHHandleFile(use string) string {
	if use == Personal {
		return "id_ecdsa_sk"
	}

	return use + "_ecdsa_sk"
}
