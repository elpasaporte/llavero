// Package ssh holds the commands that make SSH keys in this Mac's Secure
// Enclave: one key per use, Touch ID on each use, and a handle in ~/.ssh that
// only this Mac can use.
package ssh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/elpasaporte/llavero/internal/domain/name"
	"github.com/elpasaporte/llavero/internal/infra/ctk"
)

const (
	privateFile = 0o600
	publicFile  = 0o644
	sshDir      = 0o700
)

var errHandleExists = errors.New("the handle exists: pass --force to write it again")

// Command returns the ssh command group.
func Command() *cli.Command {
	return &cli.Command{
		Name:  "ssh",
		Usage: "SSH keys in this Mac's Secure Enclave",
		Commands: []*cli.Command{
			{
				Name: "new",
				Usage: "make the key for a use (personal, or a company such as baly) and write its handle to " +
					"~/.ssh/id_ecdsa_sk or ~/.ssh/<use>_ecdsa_sk",
				Arguments: []cli.Argument{
					&cli.StringArg{Name: "use", Value: name.Personal, UsageText: "personal or a company"},
				},
				Flags: []cli.Flag{
					&cli.BoolFlag{Name: "force", Usage: "write the handle again when it exists"},
					&cli.StringFlag{
						Name:  "comment",
						Usage: "the public key's comment (default: <user>@<host> [<use>] secure-enclave)",
					},
				},
				Action: newKey,
			},
			{
				Name:   "ls",
				Usage:  "list this Mac's Secure Enclave SSH keys",
				Action: list,
			},
		},
	}
}

func newKey(ctx context.Context, cmd *cli.Command) error {
	use := cmd.StringArg("use")
	if err := name.Use(use); err != nil {
		return err
	}

	host, err := ctk.HostName(ctx)
	if err != nil {
		return err
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("find the home folder: %w", err)
	}

	file := filepath.Join(home, ".ssh", name.SSHHandleFile(use))
	if _, err := os.Stat(file); err == nil && !cmd.Bool("force") {
		return fmt.Errorf("%s: %w", file, errHandleExists)
	}

	label := name.SSHKeyLabel(use, host)
	if err := ensureKey(ctx, label, comment(cmd, use, host)); err != nil {
		return err
	}

	handle, public, err := ctk.SSHHandle(ctx, label)
	if err != nil {
		return err
	}

	public = withComment(public, comment(cmd, use, host))
	if err := writeHandle(file, handle, public); err != nil {
		return err
	}

	if _, err := fmt.Fprintf(cmd.Writer, "%s", public); err != nil {
		return fmt.Errorf("write the public key: %w", err)
	}

	hintProvider(cmd, home)

	return nil
}

// hintProvider tells how to make ssh use the key when ~/.ssh/config does not
// name a SecurityKeyProvider yet.
func hintProvider(cmd *cli.Command, home string) {
	if providerConfigured(home) {
		return
	}

	_, _ = fmt.Fprintf(cmd.ErrWriter,
		"add to ~/.ssh/config, so ssh can use the key:\nHost *\n\tSecurityKeyProvider %s\n", ctk.Provider)
}

// ensureKey makes the Secure Enclave key with label unless it exists.
func ensureKey(ctx context.Context, label, commonName string) error {
	_, found, err := ctk.Find(ctx, label)
	if err != nil {
		return err
	}

	if found {
		return nil
	}

	return ctk.Create(ctx, label, commonName)
}

// writeHandle writes the handle, which only the owner may read, and the
// public key beside it.
func writeHandle(file string, handle, public []byte) error {
	if err := os.MkdirAll(filepath.Dir(file), sshDir); err != nil {
		return fmt.Errorf("make ~/.ssh: %w", err)
	}

	if err := os.WriteFile(file, handle, privateFile); err != nil {
		return fmt.Errorf("write the handle: %w", err)
	}

	if err := os.WriteFile(file+".pub", public, publicFile); err != nil { //nolint:gosec // a public key is not a secret
		return fmt.Errorf("write the public key: %w", err)
	}

	return nil
}

func comment(cmd *cli.Command, use, host string) string {
	if c := cmd.String("comment"); c != "" {
		return c
	}

	login := "user"
	if u, err := user.Current(); err == nil {
		login = u.Username
	}

	if use == name.Personal {
		return login + "@" + host + " secure-enclave"
	}

	return login + "@" + host + " " + use + " secure-enclave"
}

// withComment replaces the comment of an OpenSSH public key line.
func withComment(public []byte, comment string) []byte {
	fields := strings.Fields(string(public))
	if len(fields) < 2 { //nolint:mnd // a key type and the key
		return public
	}

	return []byte(fields[0] + " " + fields[1] + " " + comment + "\n")
}

func providerConfigured(home string) bool {
	config, err := os.ReadFile(filepath.Join(home, ".ssh", "config")) //nolint:gosec // the user's own ssh config
	if err != nil {
		return false
	}

	return bytes.Contains(bytes.ToLower(config), []byte("securitykeyprovider"))
}

func list(ctx context.Context, cmd *cli.Command) error {
	ids, err := ctk.List(ctx)
	if err != nil {
		return err
	}

	for _, id := range ids {
		if !strings.HasPrefix(id.Label, "ssh ") {
			continue
		}

		if _, err := fmt.Fprintf(cmd.Writer, "%s\t%s\t%s\n", id.Label, id.Fingerprint, id.Protection); err != nil {
			return fmt.Errorf("write the list: %w", err)
		}
	}

	return nil
}
