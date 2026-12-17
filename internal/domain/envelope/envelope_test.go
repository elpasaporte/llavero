package envelope_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/elpasaporte/llavero/internal/domain/envelope"
)

func TestRoundTrip(t *testing.T) {
	t.Parallel()

	sealed := []byte{0x04, 0x01, 0x02}

	got, err := envelope.Unwrap(envelope.Wrap(sealed))
	if err != nil || !bytes.Equal(got, sealed) {
		t.Fatalf("Unwrap(Wrap(x)) = %x, %v; want %x", got, err, sealed)
	}
}

func TestUnwrapRefuses(t *testing.T) {
	t.Parallel()

	for _, b := range [][]byte{nil, []byte("llavero/1\n"), []byte("llavero/2\nx"), []byte("plain")} {
		if _, err := envelope.Unwrap(b); !errors.Is(err, envelope.ErrFormat) {
			t.Errorf("Unwrap(%q) = %v, want ErrFormat", b, err)
		}
	}
}
