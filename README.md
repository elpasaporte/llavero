# llavero

![El Pasaporte logo: a passport with a key on its cover](https://raw.githubusercontent.com/elpasaporte/.github/main/brand/logo.svg)

*Llavero* is Spanish for "keyring": llavero keeps secrets and SSH keys on one Mac, bound to its Secure Enclave, so they open only on that Mac and only with Touch ID.

It is part of [elpasaporte](https://github.com/elpasaporte), a family of tools around a [gopass](https://github.com/gopasspw/gopass) password store. gopass is the store that every device shares; llavero is for what must stay on one machine: an API token for this laptop, the passphrase of a key that lives only here, the SSH keys of this Mac.

## How it keeps a secret

- `llavero init` makes a P-256 key in the Secure Enclave with `sc_auth`, protected by Touch ID. The private half cannot leave the chip: not in a backup, not in a copy of the keychain, not with root.
- `llavero set` encrypts the value with that key's public half (ECIES with AES-GCM, as Security.framework does it) and stores the result in the login keychain. This step needs no Touch ID.
- `llavero get` asks the Secure Enclave to decrypt, and macOS asks for Touch ID first.

A copy of the keychain on another Mac holds only ciphertext that no other machine can open. When this Mac is gone, its secrets are gone with it: keep in gopass, or on paper, whatever you need to recover.

## SSH keys

`llavero ssh new [use]` makes an SSH key in the Secure Enclave with Touch ID on each use, one key per use: `personal` (GitHub, your own hosts) or a company (`baly`, `acme`). It writes the key's handle to `~/.ssh/id_ecdsa_sk` (personal) or `~/.ssh/<use>_ecdsa_sk`, and prints the public key to put on GitHub or a server. The handle only names the key in the Secure Enclave: it is useless on any other machine. OpenSSH reaches the key through Apple's provider, so `~/.ssh/config` needs:

```
Host *
    SecurityKeyProvider /usr/lib/ssh-keychain.dylib
```

The same key signs git commits: set `gpg.format ssh`, `user.signingkey ~/.ssh/id_ecdsa_sk.pub`, and a `gpg.ssh.program` that runs `ssh-keygen` with `SSH_SK_PROVIDER=/usr/lib/ssh-keychain.dylib`.

## Use

```bash
llavero init                          # once per Mac: the key that seals the secrets
llavero set github.com/token          # type the value twice at a hidden prompt
printf '%s' "$TOKEN" | llavero set ci/token
llavero get github.com/token          # Touch ID, then the value on standard output
TOKEN=$(llavero get ci/token)         # no trailing newline in a pipe
llavero ls
llavero rm ci/token
llavero ssh new                       # ~/.ssh/id_ecdsa_sk
llavero ssh new baly                  # ~/.ssh/baly_ecdsa_sk
llavero ssh ls
```

A value never comes from the command line, where `ps` and the shell history would keep it.

## Status

llavero has no release yet; install it from source. It needs macOS with a Secure Enclave (Apple silicon, or an Intel Mac with a T2 chip) and Touch ID or a paired Apple Watch.

```bash
go install github.com/elpasaporte/llavero/cmd/llavero@latest
```

## License

MIT, see [LICENSE](LICENSE).
