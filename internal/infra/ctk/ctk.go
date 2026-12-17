// Package ctk makes and lists the Secure Enclave keys of this Mac with
// sc_auth (CryptoTokenKit), and writes the SSH key handles of those keys with
// ssh-keygen and Apple's provider /usr/lib/ssh-keychain.dylib.
package ctk

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Provider is Apple's FIDO provider that lets OpenSSH use Secure Enclave keys.
const Provider = "/usr/lib/ssh-keychain.dylib"

// ErrNoHandle is returned when ssh-keygen wrote no handle for a key.
var ErrNoHandle = errors.New("ssh-keygen wrote no handle for this key")

// Identity is a Secure Enclave key that sc_auth lists.
type Identity struct {
	// Label names the key; llavero's own labels are "llavero <host>" and
	// "ssh <use> <host>".
	Label string
	// Fingerprint is the SHA256 fingerprint of the public key, as ssh prints it.
	Fingerprint string
	// Protection is "bio" when each use asks for Touch ID.
	Protection string
}

// Create makes a non-exportable P-256 key in the Secure Enclave that asks for
// Touch ID on each use (sc_auth create-ctk-identity -k p-256-ne -t bio).
func Create(ctx context.Context, label, commonName string) error {
	// The program is fixed, and label and name are separate arguments, never a shell.
	out, err := exec.CommandContext(ctx, "sc_auth", "create-ctk-identity", //nolint:gosec // see above
		"-l", label, "-k", "p-256-ne", "-t", "bio", "-N", commonName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sc_auth create-ctk-identity %q: %w: %s", label, err, bytes.TrimSpace(out))
	}

	return nil
}

// List gives the Secure Enclave identities of this Mac.
func List(ctx context.Context) ([]Identity, error) {
	out, err := exec.CommandContext(ctx, "sc_auth", "list-ctk-identities", "-t", "ssh").Output()
	if err != nil {
		return nil, fmt.Errorf("sc_auth list-ctk-identities: %w", err)
	}

	return parseList(string(out)), nil
}

// parseList reads sc_auth's table, whose columns are aligned under a header:
// a label may hold spaces, so the columns are cut where the header puts them.
func parseList(out string) []Identity {
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) < 2 { //nolint:mnd // a header and at least one row
		return nil
	}

	header := lines[0]
	hash := strings.Index(header, "Public Key Hash")
	prot := strings.Index(header, "Prot")
	label := strings.Index(header, "Label")
	common := strings.Index(header, "Common Name")

	if hash < 0 || prot < 0 || label < 0 || common < 0 {
		return nil
	}

	ids := make([]Identity, 0, len(lines)-1)

	for _, line := range lines[1:] {
		if len(line) < common {
			continue
		}

		ids = append(ids, Identity{
			Label:       strings.TrimSpace(line[label:common]),
			Fingerprint: strings.TrimSpace(line[hash:prot]),
			Protection:  strings.TrimSpace(line[prot:label]),
		})
	}

	return ids
}

// Find gives the identity with label, and whether there is one.
func Find(ctx context.Context, label string) (Identity, bool, error) {
	ids, err := List(ctx)
	if err != nil {
		return Identity{}, false, err
	}

	for _, id := range ids {
		if id.Label == label {
			return id, true, nil
		}
	}

	return Identity{Label: "", Fingerprint: "", Protection: ""}, false, nil
}

// SSHHandle has ssh-keygen write the handle of every Secure Enclave key and
// returns the private handle and the public key of the one with label. The
// handle is not the key: it only names the key in the Secure Enclave, so it
// works on this Mac alone.
func SSHHandle(ctx context.Context, label string) ([]byte, []byte, error) {
	dir, err := os.MkdirTemp("", "llavero-")
	if err != nil {
		return nil, nil, fmt.Errorf("make a temporary folder: %w", err)
	}

	defer func() { _ = os.RemoveAll(dir) }()

	cmd := exec.CommandContext(ctx, "ssh-keygen", "-w", Provider, "-K", "-N", "")
	cmd.Dir = dir

	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, nil, fmt.Errorf("ssh-keygen -K: %w: %s", err, bytes.TrimSpace(out))
	}

	// ssh-keygen names each file id_ecdsa_sk_rk_<application>, and the
	// application of a CryptoTokenKit key is "ssh:" followed by its label.
	base := filepath.Join(dir, "id_ecdsa_sk_rk_ssh "+label)

	handle, err := os.ReadFile(base) //nolint:gosec // the path is in our own temporary folder
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %q", ErrNoHandle, label)
	}

	public, err := os.ReadFile(base + ".pub") //nolint:gosec // the path is in our own temporary folder
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %q", ErrNoHandle, label)
	}

	return handle, public, nil
}

// HostName gives this Mac's local host name (scutil --get LocalHostName).
func HostName(ctx context.Context) (string, error) {
	out, err := exec.CommandContext(ctx, "scutil", "--get", "LocalHostName").Output()
	if err != nil {
		return "", fmt.Errorf("scutil --get LocalHostName: %w", err)
	}

	return strings.TrimSpace(string(out)), nil
}
