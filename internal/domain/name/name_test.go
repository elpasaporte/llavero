package name_test

import (
	"errors"
	"testing"

	"github.com/elpasaporte/llavero/internal/domain/name"
)

func TestSecret(t *testing.T) {
	t.Parallel()

	for _, ok := range []string{"gh", "github.com/1995parham", "a.b_c-d@e+f", "x"} {
		if err := name.Secret(ok); err != nil {
			t.Errorf("Secret(%q) = %v, want nil", ok, err)
		}
	}

	for _, bad := range []string{"", "-x", "Upper", "a b", "/root", string(make([]byte, 129))} {
		if err := name.Secret(bad); !errors.Is(err, name.ErrSecret) {
			t.Errorf("Secret(%q) = %v, want ErrSecret", bad, err)
		}
	}
}

func TestUse(t *testing.T) {
	t.Parallel()

	if err := name.Use("baly"); err != nil {
		t.Errorf("Use(baly) = %v", err)
	}

	for _, bad := range []string{"", "a_b", "x/y", "-a"} {
		if err := name.Use(bad); !errors.Is(err, name.ErrUse) {
			t.Errorf("Use(%q) = %v, want ErrUse", bad, err)
		}
	}
}

func TestLabelsAndFiles(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		name.SecretKeyLabel("mac"):      "llavero mac",
		name.SSHKeyLabel("baly", "mac"): "ssh baly mac",
		name.SSHHandleFile("personal"):  "id_ecdsa_sk",
		name.SSHHandleFile("baly"):      "baly_ecdsa_sk",
	}
	for got, want := range cases {
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
