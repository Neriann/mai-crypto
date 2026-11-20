package des

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKnownVectors(t *testing.T) {
	tests := []struct {
		name string
		key  string
		pt   string
		ct   string
	}{
		{
			name: "classic",
			key:  "133457799BBCDFF1",
			pt:   "0123456789ABCDEF",
			ct:   "85E813540F0AB405",
		},
		{
			name: "now-is-t",
			key:  "0123456789ABCDEF",
			pt:   "4E6F772069732074",
			ct:   "3FA40E8A984D4815",
		},
		{
			name: "all-zero",
			key:  "0000000000000000",
			pt:   "0000000000000000",
			ct:   "8CA64DE9C1B123A7",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New()
			if err := c.SetKey(mustHex(t, tt.key)); err != nil {
				t.Fatal(err)
			}

			ct, err := c.Encrypt(mustHex(t, tt.pt))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(ct, mustHex(t, tt.ct)) {
				t.Fatalf("Encrypt = %X, want %s", ct, tt.ct)
			}

			pt, err := c.Decrypt(ct)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pt, mustHex(t, tt.pt)) {
				t.Fatalf("Decrypt = %X, want %s", pt, tt.pt)
			}
		})
	}
}

func TestKeyExpansion(t *testing.T) {
	keys, err := (KeyExpander{}).ExpandKey(mustHex(t, "133457799BBCDFF1"))
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != RoundCount {
		t.Fatalf("got %d round keys, want %d", len(keys), RoundCount)
	}
	for i, k := range keys {
		if len(k) != 6 {
			t.Fatalf("round key %d has %d bytes, want 6", i+1, len(k))
		}
	}
	if got, want := keys[0], mustHex(t, "1B02EFFC7072"); !bytes.Equal(got, want) {
		t.Fatalf("K1 = %X, want %X", got, want)
	}
}

func TestRoundFunction(t *testing.T) {
	keys, err := (KeyExpander{}).ExpandKey(mustHex(t, "133457799BBCDFF1"))
	if err != nil {
		t.Fatal(err)
	}

	got, err := (desRoundTransformer{}).Apply(mustHex(t, "F0AAF0AA"), keys[0])
	if err != nil {
		t.Fatal(err)
	}
	if want := mustHex(t, "234AA9BB"); !bytes.Equal(got, want) {
		t.Fatalf("F(R0, K1) = %X, want %X", got, want)
	}
}

func TestErrors(t *testing.T) {
	c := New()
	if c.BlockSize() != BlockSize {
		t.Fatalf("BlockSize = %d, want %d", c.BlockSize(), BlockSize)
	}
	if err := c.SetKey(make([]byte, 7)); err == nil {
		t.Fatal("expected an error for a short key")
	}
	if err := c.SetKey(make([]byte, 9)); err == nil {
		t.Fatal("expected an error for a long key")
	}

	if err := c.SetKey(make([]byte, KeySize)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Encrypt(make([]byte, 7)); err == nil {
		t.Fatal("expected an error for a short block")
	}
	if _, err := c.Decrypt(make([]byte, 9)); err == nil {
		t.Fatal("expected an error for a long block")
	}

	if _, err := (desRoundTransformer{}).Apply(make([]byte, 3), make([]byte, 6)); err == nil {
		t.Fatal("expected an error for a short round input")
	}
	if _, err := (desRoundTransformer{}).Apply(make([]byte, 4), make([]byte, 5)); err == nil {
		t.Fatal("expected an error for a short round key")
	}
}
