package xmssmt_test

import (
	"testing"

	xmssmt "github.com/bwesterb/go-xmssmt"
)

func TestPublicKeyUnmarshalRejectsUnsupportedHash(t *testing.T) {
	params := xmssmt.Params{
		Func: xmssmt.SHA2, N: 32, FullHeight: 10, D: 1, WotsW: 16,
	}
	header, err := params.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// Change only the two-bit hash selector to the unsupported value 3.
	header[2] |= 0xc0
	encoded := make([]byte, 68)
	copy(encoded, header)

	var pk xmssmt.PublicKey
	if err := pk.UnmarshalBinary(encoded); err == nil {
		t.Fatal("UnmarshalBinary accepted an unsupported hash function")
	}
}

func TestNewContextRejectsUnsupportedHash(t *testing.T) {
	for _, function := range []xmssmt.HashFunc{3, 255} {
		t.Run(function.String(), func(t *testing.T) {
			params := xmssmt.Params{
				Func: function, N: 32, FullHeight: 10, D: 1, WotsW: 16,
			}
			ctx, err := xmssmt.NewContext(params)
			if err == nil || ctx != nil {
				t.Fatalf("NewContext returned (%v, %v) for an unsupported hash", ctx, err)
			}
		})
	}
}

func TestPublicKeyUnmarshalSupportedHashes(t *testing.T) {
	for _, function := range []xmssmt.HashFunc{xmssmt.SHA2, xmssmt.SHAKE, xmssmt.SHAKE256} {
		t.Run(function.String(), func(t *testing.T) {
			params := xmssmt.Params{
				Func: function, N: 32, FullHeight: 10, D: 1, WotsW: 16,
			}
			if ctx, err := xmssmt.NewContext(params); err != nil || ctx == nil {
				t.Fatalf("NewContext returned (%v, %v) for a supported hash", ctx, err)
			}
			header, err := params.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			encoded := make([]byte, 68)
			copy(encoded, header)
			var pk xmssmt.PublicKey
			if err := pk.UnmarshalBinary(encoded); err != nil {
				t.Fatalf("UnmarshalBinary rejected a supported hash: %v", err)
			}
		})
	}
}
