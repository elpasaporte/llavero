# llavero

<p align="center">
  <img src=".github/assets/banner.webp" alt="llavero: a panda opens a chip-shaped vault with its paw print" width="880">
</p>

<p align="center">
  <a href="https://github.com/elpasaporte/llavero/actions/workflows/ci.yaml"><img src="https://img.shields.io/github/actions/workflow/status/elpasaporte/llavero/ci.yaml?branch=main&style=flat-square&label=ci" alt="ci"></a>
  <a href="https://github.com/elpasaporte/llavero/blob/main/go.mod"><img src="https://img.shields.io/github/go-mod/go-version/elpasaporte/llavero?style=flat-square&color=0891b2" alt="go"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-6366f1?style=flat-square" alt="license"></a>
  <a href="https://elpasaporte.github.io"><img src="https://img.shields.io/badge/part_of-El_Pasaporte-312e81?style=flat-square" alt="El Pasaporte"></a>
</p>

*Llavero* is Spanish for "keyring". llavero keeps secrets and SSH keys on one Mac, bound to its Secure Enclave, so they open only on that Mac and only with Touch ID.

- 👆 **Touch ID each time** you open a secret or use an SSH key.
- 💻 **Only this Mac**: a copy of the keychain is useless on another machine.
- 🔑 **SSH keys too**, one for each use, and they can sign your git commits.
- 🙈 **Never on the command line**, where `ps` and the shell history would keep a value.

It is part of [El Pasaporte](https://github.com/elpasaporte), a family of tools around one [gopass](https://www.gopass.pw/) password store. gopass is for what every device shares. llavero is for what must stay on one machine: an API token for this laptop, or its SSH keys.

> [!IMPORTANT]
> When this Mac is gone, its secrets are gone too. Keep what you need to recover in gopass or on paper.

## 📦 Install

```bash
go install github.com/elpasaporte/llavero/cmd/llavero@latest
```

You need a Mac with a Secure Enclave (Apple silicon, or Intel with a T2 chip), and Touch ID or a paired Apple Watch.

> [!NOTE]
> llavero has no release yet, so you install it from source.

## 🚀 Quick start

1. Make the key that seals your secrets, once for each Mac:

   ```bash
   llavero init
   ```

2. Save a secret. llavero asks for the value twice and doesn't show it:

   ```bash
   llavero set github.com/token
   ```

3. Open it with Touch ID:

   ```bash
   llavero get github.com/token
   ```

In a script, use a pipe or a variable:

```bash
printf '%s' "$TOKEN" | llavero set ci/token
TOKEN=$(llavero get ci/token)         # no trailing newline in a pipe
```

`llavero ls` lists the names, and `llavero rm ci/token` removes a secret.

## 🔑 SSH keys

```bash
llavero ssh new                       # ~/.ssh/id_ecdsa_sk
llavero ssh new acme                  # ~/.ssh/acme_ecdsa_sk
llavero ssh ls
```

Each command makes a key inside the Secure Enclave and prints the public half, which you put on GitHub or a server. The file in `~/.ssh` only names the key, so it is useless on any other machine.

OpenSSH reaches the key through Apple's provider. Add this to `~/.ssh/config`:

```text
Host *
    SecurityKeyProvider /usr/lib/ssh-keychain.dylib
```

The same key signs git commits: set `gpg.format ssh`, `user.signingkey ~/.ssh/id_ecdsa_sk.pub`, and a `gpg.ssh.program` that runs `ssh-keygen` with `SSH_SK_PROVIDER=/usr/lib/ssh-keychain.dylib`.

## 🛡️ How it keeps a secret

- `llavero init` makes a P-256 key in the Secure Enclave with `sc_auth`, protected by Touch ID. The private half cannot leave the chip: not in a backup, not in a copy of the keychain, not with root.
- `llavero set` encrypts the value with that key's public half (ECIES with AES-GCM, as Security.framework does it) and stores the result in the login keychain. This step needs no Touch ID.
- `llavero get` asks the Secure Enclave to decrypt, and macOS asks for Touch ID first.

## 🛠️ Development

```bash
just ci    # lint, tests with the race detector, go mod tidy check, build
```

## License

[MIT](LICENSE). The illustration in the banner was made with an image model.
