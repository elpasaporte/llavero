package ctk_test

import (
	"testing"

	"github.com/elpasaporte/llavero/internal/infra/ctk"
)

func TestParseList(t *testing.T) {
	t.Parallel()

	// the header and one row of `sc_auth list-ctk-identities -t ssh`
	out := "Key Type Public Key Hash                                    " +
		"Prot Label                     Common Name              Email Address Valid To           Valid \n" +
		"p-256-ne SHA256:v48bA9a8/44rYYjPcCIGACqVdQ7PT4rl9vHmgkiaULc " +
		"bio  ssh baly mac              parham@mac baly                        12/17/27, 10:22 AM YES   \n"

	ids := ctk.ParseList(out)
	if len(ids) != 1 {
		t.Fatalf("got %d identities, want 1", len(ids))
	}

	want := ctk.Identity{
		Label:       "ssh baly mac",
		Fingerprint: "SHA256:v48bA9a8/44rYYjPcCIGACqVdQ7PT4rl9vHmgkiaULc",
		Protection:  "bio",
	}
	if ids[0] != want {
		t.Fatalf("got %+v, want %+v", ids[0], want)
	}
}

func TestParseListEmpty(t *testing.T) {
	t.Parallel()

	if ids := ctk.ParseList("Key Type Public Key Hash Prot Label Common Name\n"); len(ids) != 0 {
		t.Fatalf("got %d identities from a header alone", len(ids))
	}
}
