package filecrypt

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"coursework/internal/cipher"
)

func TestFileRoundTrip(t *testing.T) {
	for _, algorithm := range []struct {
		name               string
		keySize, blockSize int
	}{{"MacGuffin", 16, 8}, {"MAGENTA", 16, 16}, {"MAGENTA", 24, 16}, {"MAGENTA", 32, 16}} {
		for _, size := range []int{0, 1, algorithm.blockSize - 1, algorithm.blockSize, algorithm.blockSize + 1, 257} {
			t.Run(fmt.Sprintf("%s/%d/%d", algorithm.name, algorithm.keySize, size), func(t *testing.T) {
				key := bytes.Repeat([]byte{0xea}, algorithm.keySize)
				plain := make([]byte, size)
				for i := range plain {
					plain[i] = byte(i)
				}
				first, err := Seal(algorithm.name, key, plain)
				if err != nil {
					t.Fatal(err)
				}
				second, err := Seal(algorithm.name, key, plain)
				if err != nil || bytes.Equal(first, second) {
					t.Fatalf("expected distinct envelopes: %v", err)
				}
				wantSize := 5 + algorithm.blockSize + (size/algorithm.blockSize+1)*algorithm.blockSize + 32
				if len(first) != wantSize {
					t.Fatalf("envelope size %d, want %d", len(first), wantSize)
				}
				got, err := Open(algorithm.name, key, first)
				if err != nil || !bytes.Equal(got, plain) {
					t.Fatalf("round trip = %x, %v", got, err)
				}
			})
		}
	}
}

func TestRejectInvalidEnvelope(t *testing.T) {
	key := make([]byte, 16)
	data, err := Seal("magenta", key, []byte("binary\x00data"))
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []int{0, 4, 5, 21, len(data) - 1} {
		bad := bytes.Clone(data)
		bad[index] ^= 1
		if _, err := Open("magenta", key, bad); !errors.Is(err, ErrEnvelope) {
			t.Errorf("modified byte %d: %v", index, err)
		}
	}
	for i := range data {
		if _, err := Open("magenta", key, data[:i]); !errors.Is(err, ErrEnvelope) {
			t.Errorf("truncated at %d: %v", i, err)
		}
	}
	if _, err := Open("macguffin", key, data); !errors.Is(err, ErrEnvelope) {
		t.Errorf("wrong algorithm: %v", err)
	}
	if _, err := Open("magenta", bytes.Repeat([]byte{1}, 16), data); !errors.Is(err, ErrEnvelope) {
		t.Errorf("wrong key: %v", err)
	}
	// Authenticate an altered IV to exercise both padding checks after MAC verification.
	for _, index := range []int{5 + 15, 5 + 14} {
		payload := bytes.Clone(data[:len(data)-32])
		if index == 5+15 {
			payload[index] ^= 5 // Five padding bytes become zero.
		} else {
			payload[index] ^= 1
		}
		bad := append(payload, tag(2, key, payload)...)
		if _, err := Open("magenta", key, bad); !errors.Is(err, ErrEnvelope) {
			t.Errorf("bad padding at %d: %v", index, err)
		}
	}
}

func TestFileInvalidArguments(t *testing.T) {
	for _, action := range []func(string, []byte, []byte) ([]byte, error){Seal, Open} {
		if _, err := action("invalid", nil, nil); err == nil {
			t.Error("unknown algorithm accepted")
		}
		if _, err := action("magenta", []byte{1}, nil); !errors.Is(err, cipher.ErrKeySize) {
			t.Errorf("key size: %v", err)
		}
		if _, err := action("macguffin", make([]byte, 16), make([]byte, MaxEnvelope+1)); !errors.Is(err, ErrTooLarge) {
			t.Errorf("size limit: %v", err)
		}
	}
}
