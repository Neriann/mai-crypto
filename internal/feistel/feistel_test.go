package feistel

import (
	"bytes"
	"testing"
)

type sliceExpander [][]byte

func (e sliceExpander) ExpandKey([]byte) ([][]byte, error) {
	return e, nil
}

type xorRound struct{}

func (xorRound) Apply(half, key []byte) ([]byte, error) {
	out := make([]byte, len(half))
	for i := range half {
		out[i] = half[i] ^ key[i]
	}
	return out, nil
}

type fixedRound struct {
	n int
}

func (r fixedRound) Apply(half, key []byte) ([]byte, error) {
	return make([]byte, r.n), nil
}

func TestNetworkRoundTrip(t *testing.T) {
	keys := [][]byte{
		{0x01, 0x02, 0x03, 0x04},
		{0x11, 0x12, 0x13, 0x14},
		{0x21, 0x22, 0x23, 0x24},
	}

	net := NewNetwork(8, sliceExpander(keys), xorRound{})
	if err := net.SetKey(nil); err != nil {
		t.Fatal(err)
	}

	src := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	enc, err := net.Process(src, false)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(enc, src) {
		t.Fatal("ciphertext equals plaintext")
	}

	dec, err := net.Process(enc, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec, src) {
		t.Fatalf("decrypt = %X, want %X", dec, src)
	}
}

func TestNetworkSingleRound(t *testing.T) {
	key := []byte{0xFF, 0xFF, 0xFF, 0xFF}
	net := NewNetwork(8, sliceExpander{key}, xorRound{})
	if err := net.SetKey(nil); err != nil {
		t.Fatal(err)
	}

	src := []byte{1, 1, 1, 1, 2, 2, 2, 2}
	enc, err := net.Process(src, false)
	if err != nil {
		t.Fatal(err)
	}

	// L' = R = 02.., R' = L XOR R XOR K = 01.. XOR 02.. XOR FF.. = FC..
	want := []byte{0xFC, 0xFC, 0xFC, 0xFC, 0x02, 0x02, 0x02, 0x02}
	if !bytes.Equal(enc, want) {
		t.Fatalf("single round = %X, want %X", enc, want)
	}

	dec, err := net.Process(enc, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dec, src) {
		t.Fatalf("decrypt = %X, want %X", dec, src)
	}
}

func TestNetworkErrors(t *testing.T) {
	net := NewNetwork(8, sliceExpander{{1, 2, 3, 4}}, xorRound{})
	if _, err := net.Process(make([]byte, 8), false); err == nil {
		t.Fatal("expected error when key is not set")
	}

	if err := net.SetKey(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := net.Process(make([]byte, 7), false); err == nil {
		t.Fatal("expected error for a wrong block size")
	}

	empty := NewNetwork(8, sliceExpander{}, xorRound{})
	if err := empty.SetKey(nil); err == nil {
		t.Fatal("expected error for an empty round-key list")
	}

	bad := NewNetwork(8, sliceExpander{{1, 2, 3, 4}}, fixedRound{n: 3})
	if err := bad.SetKey(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := bad.Process(make([]byte, 8), false); err == nil {
		t.Fatal("expected error when the round function returns the wrong size")
	}
}
