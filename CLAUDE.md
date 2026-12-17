# CLAUDE.md

llavero is a Go CLI that keeps secrets and SSH keys on one Mac, bound to its Secure Enclave. The layout follows the `go-projects` skill: `cmd/llavero`, `internal/cmd` (urfave/cli v3: `secret` for init/set/get/ls/rm, `ssh` for ssh new/ls), `internal/domain` (pure: `name`, `envelope`), `internal/infra` (`macos`: cgo against Security.framework; `ctk`: `sc_auth`, `ssh-keygen` and `scutil`).

## Commands

```bash
just ci     # lint, test -race, tidy check, build: what CI runs (on macos-latest)
just test
just lint
```

## Rules

- **Nothing llavero stores opens on another machine.** A secret is sealed by the public half of the Secure Enclave key `llavero <LocalHostName>` and stored as a generic password of service `llavero` in the login keychain; the item's kind names the key that sealed it. Never add a mode that keeps a value in the clear, a key that can be exported, or a way to move secrets to another Mac.
- **Every key asks for Touch ID on each use** (`sc_auth ... -k p-256-ne -t bio`). Do not add a flag that makes a key without it.
- **A value never passes through the command line.** `set` reads a hidden prompt (twice) or standard input; `get` writes to standard output with no newline unless it is a terminal. Never add a value argument, a log line or an error message that holds a value.
- **The envelope format is versioned** (`internal/domain/envelope`, `llavero/1\n` + ECIES ciphertext). Stored items live for years: change it only with a new version, and keep reading the old one.
- **SSH key labels are `ssh <use> <LocalHostName>`**, and a handle goes to `~/.ssh/id_ecdsa_sk` (use `personal`) or `~/.ssh/<use>_ecdsa_sk`. ssh-keygen names the handle it writes after the key's application, `ssh:<label>`; `ctk.SSHHandle` relies on that.
- **The cgo code is `macos_darwin.{c,h,go}`**; `macos_other.go` makes every call return `ErrUnsupported`, so the module builds on Linux (CI checks it). The linter config excludes gocritic `dupSubExpr` and `nlreturn` for `macos_darwin.go` only, because cgo's generated code trips them.
- **Tests never touch the real keychain or Secure Enclave**: they would ask for Touch ID and change the user's machine. Test the parsing and the domain; try the commands by hand.
- **No secret in this public repository**: no key handle, public key of a real person, token or keychain dump. `.gitignore` refuses `*_ecdsa_sk` and `*.key`.
