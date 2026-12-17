// Package cmd builds llavero's command tree.
package cmd

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"github.com/carlmjohnson/versioninfo"
	"github.com/urfave/cli/v3"

	"github.com/elpasaporte/llavero/internal/cmd/secret"
	"github.com/elpasaporte/llavero/internal/cmd/ssh"
)

// Command returns the root command.
func Command() *cli.Command {
	return &cli.Command{
		Name:    "llavero",
		Usage:   "secrets and SSH keys bound to this Mac's Secure Enclave, opened with Touch ID",
		Version: versioninfo.Short(),
		Commands: append(secret.Commands(),
			ssh.Command(),
		),
	}
}

// Execute runs llavero with the process arguments and exits non-zero on error.
func Execute() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)

	err := Command().Run(ctx, os.Args)

	stop()

	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "llavero:", err)

		os.Exit(1)
	}
}
