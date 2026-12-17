package ssh_test

import (
	"testing"

	"github.com/elpasaporte/llavero/internal/cmd/ssh"
)

func TestWithComment(t *testing.T) {
	t.Parallel()

	in := []byte("sk-ecdsa-sha2-nistp256@openssh.com AAAAkey ssh:\n")

	got := string(ssh.WithComment(in, "parham@mac baly secure-enclave"))
	if want := "sk-ecdsa-sha2-nistp256@openssh.com AAAAkey parham@mac baly secure-enclave\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	if got := string(ssh.WithComment([]byte("junk"), "c")); got != "junk" {
		t.Fatalf("a line without a key changed: %q", got)
	}
}
