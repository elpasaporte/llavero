// Command llavero keeps secrets and SSH keys on this Mac, bound to its Secure
// Enclave: what it stores opens only here, and only with Touch ID.
package main

import "github.com/elpasaporte/llavero/internal/cmd"

func main() {
	cmd.Execute()
}
