// Package secret holds the commands that keep secrets: each value is sealed
// by this Mac's Secure Enclave key and stored in the login keychain, so a copy
// of the keychain opens nothing on another machine.
package secret

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/urfave/cli/v3"
	"golang.org/x/term"

	"github.com/elpasaporte/llavero/internal/domain/envelope"
	"github.com/elpasaporte/llavero/internal/domain/name"
	"github.com/elpasaporte/llavero/internal/infra/ctk"
	"github.com/elpasaporte/llavero/internal/infra/macos"
)

// service is the keychain service of every item llavero stores.
const service = "llavero"

var (
	errNoKey    = errors.New("this Mac has no llavero key yet: run `llavero init`")
	errExists   = errors.New("the secret exists: pass --force to replace it")
	errEmpty    = errors.New("the value is empty")
	errMismatch = errors.New("the two values differ")
	errDeclined = errors.New("not removed")
)

// Commands returns init, set, get, ls and rm.
func Commands() []*cli.Command {
	nameArg := []cli.Argument{&cli.StringArg{Name: "name", UsageText: "the secret's name"}}

	return []*cli.Command{
		{
			Name:   "init",
			Usage:  "make this Mac's Secure Enclave key for secrets (Touch ID on each use)",
			Action: initKey,
		},
		{
			Name:      "set",
			Usage:     "seal a value from standard input, or typed at a hidden prompt, and store it",
			Arguments: nameArg,
			Flags:     []cli.Flag{&cli.BoolFlag{Name: "force", Usage: "replace a secret that exists"}},
			Action:    set,
		},
		{
			Name:      "get",
			Usage:     "open a secret with Touch ID and print it",
			Arguments: nameArg,
			Action:    get,
		},
		{
			Name:   "ls",
			Usage:  "list the names of the secrets",
			Action: list,
		},
		{
			Name:      "rm",
			Usage:     "remove a secret",
			Arguments: nameArg,
			Flags:     []cli.Flag{&cli.BoolFlag{Name: "yes", Aliases: []string{"y"}, Usage: "do not ask"}},
			Action:    remove,
		},
	}
}

func keyLabel(ctx context.Context) (string, error) {
	host, err := ctk.HostName(ctx)
	if err != nil {
		return "", err
	}

	return name.SecretKeyLabel(host), nil
}

func initKey(ctx context.Context, cmd *cli.Command) error {
	label, err := keyLabel(ctx)
	if err != nil {
		return err
	}

	has, err := macos.HasKey(label)
	if err != nil {
		return err
	}

	if !has {
		if err := ctk.Create(ctx, label, label); err != nil {
			return err
		}
	}

	id, found, err := ctk.Find(ctx, label)
	if err != nil {
		return err
	}

	if !found {
		return fmt.Errorf("%q: %w", label, macos.ErrNotFound)
	}

	if _, err := fmt.Fprintf(cmd.Writer, "%s\t%s\t%s\n", id.Label, id.Fingerprint, id.Protection); err != nil {
		return fmt.Errorf("write the key: %w", err)
	}

	return nil
}

func secretName(cmd *cli.Command) (string, error) {
	n := cmd.StringArg("name")

	return n, name.Secret(n)
}

func set(ctx context.Context, cmd *cli.Command) error {
	n, err := secretName(cmd)
	if err != nil {
		return err
	}

	if !cmd.Bool("force") {
		if _, err := macos.GetItem(service, n); err == nil {
			return fmt.Errorf("%s: %w", n, errExists)
		} else if !errors.Is(err, macos.ErrNotFound) {
			return err
		}
	}

	label, err := keyLabel(ctx)
	if err != nil {
		return err
	}

	if has, err := macos.HasKey(label); err != nil {
		return err
	} else if !has {
		return errNoKey
	}

	value, err := readValue(cmd.Reader, os.Stdin)
	if err != nil {
		return err
	}

	sealed, err := macos.Seal(label, value)
	clear(value)

	if err != nil {
		return err
	}

	return macos.SetItem(service, n, "llavero: "+n, macos.Item{
		Data: envelope.Wrap(sealed),
		Kind: label,
	})
}

// readValue reads the value: typed twice at a hidden prompt when standard
// input is a terminal, otherwise everything piped in, without one trailing
// newline. The value never comes from the command line, where ps and the
// shell history would keep it.
func readValue(in io.Reader, stdin *os.File) ([]byte, error) {
	fd := int(stdin.Fd())

	if in == stdin && term.IsTerminal(fd) {
		first, err := prompt(fd, "value: ")
		if err != nil {
			return nil, err
		}

		second, err := prompt(fd, "again: ")
		if err != nil {
			return nil, err
		}

		defer clear(second)

		if !bytes.Equal(first, second) {
			clear(first)

			return nil, errMismatch
		}

		return nonEmpty(first)
	}

	value, err := io.ReadAll(in)
	if err != nil {
		return nil, fmt.Errorf("read the value: %w", err)
	}

	value = bytes.TrimSuffix(value, []byte("\n"))

	return nonEmpty(value)
}

func prompt(fd int, label string) ([]byte, error) {
	_, _ = fmt.Fprint(os.Stderr, label)

	value, err := term.ReadPassword(fd)

	_, _ = fmt.Fprintln(os.Stderr)

	if err != nil {
		return nil, fmt.Errorf("read the value: %w", err)
	}

	return value, nil
}

func nonEmpty(value []byte) ([]byte, error) {
	if len(value) == 0 {
		return nil, errEmpty
	}

	return value, nil
}

func get(_ context.Context, cmd *cli.Command) error {
	n, err := secretName(cmd)
	if err != nil {
		return err
	}

	item, err := macos.GetItem(service, n)
	if err != nil {
		return err
	}

	sealed, err := envelope.Unwrap(item.Data)
	if err != nil {
		return fmt.Errorf("%s: %w", n, err)
	}

	value, err := macos.Open(item.Kind, sealed)
	if err != nil {
		return err
	}

	defer clear(value)

	if _, err := cmd.Writer.Write(value); err != nil {
		return fmt.Errorf("write the value: %w", err)
	}

	// a newline only for a person reading a terminal, never into a pipe
	if f, ok := cmd.Writer.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		_, _ = fmt.Fprintln(cmd.Writer)
	}

	return nil
}

func list(_ context.Context, cmd *cli.Command) error {
	names, err := macos.ListItems(service)
	if err != nil {
		return err
	}

	slices.Sort(names)

	for _, n := range names {
		if _, err := fmt.Fprintln(cmd.Writer, n); err != nil {
			return fmt.Errorf("write the list: %w", err)
		}
	}

	return nil
}

func remove(_ context.Context, cmd *cli.Command) error {
	n, err := secretName(cmd)
	if err != nil {
		return err
	}

	if !cmd.Bool("yes") {
		_, _ = fmt.Fprintf(os.Stderr, "remove %s? the keychain keeps no copy [y/N] ", n)

		answer, _ := bufio.NewReader(cmd.Reader).ReadString('\n')
		if strings.TrimSpace(strings.ToLower(answer)) != "y" {
			return errDeclined
		}
	}

	return macos.DeleteItem(service, n)
}
