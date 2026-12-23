package filecrypt

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"coursework/internal/fileapi"
)

func TestFileRoundTrip(t *testing.T) {
	for _, algorithm := range []struct {
		name      string
		blockSize int
	}{{"MacGuffin", 8}, {"MAGENTA", 16}} {
		for _, size := range []int{0, 1, algorithm.blockSize - 1, algorithm.blockSize, algorithm.blockSize + 1, 257} {
			t.Run(fmt.Sprintf("%s/%d", algorithm.name, size), func(t *testing.T) {
				key := bytes.Repeat([]byte{0xea}, fileapi.AccountKeySize)
				plain := make([]byte, size)
				for i := range plain {
					plain[i] = byte(i)
				}
				first := sealAccount(t, algorithm.name, key, plain)
				second := sealAccount(t, algorithm.name, key, plain)
				if !bytes.HasPrefix(first, []byte("MAI1")) {
					t.Fatal("expected MAI1 on new account-key containers")
				}
				if bytes.Equal(first, second) {
					t.Fatal("expected distinct envelopes")
				}
				wantSize := 5 + algorithm.blockSize + (size/algorithm.blockSize+1)*algorithm.blockSize + 32
				if len(first) != wantSize {
					t.Fatalf("envelope size %d, want %d", len(first), wantSize)
				}
				got, err := openAccount(key, first)
				if err != nil || !bytes.Equal(got, plain) {
					t.Fatalf("round trip = %x, %v", got, err)
				}
			})
		}
	}
}

func TestRejectInvalidEnvelope(t *testing.T) {
	key := make([]byte, fileapi.AccountKeySize)
	data := sealAccount(t, "magenta", key, []byte("binary\x00data"))
	modifiedMarker := bytes.Clone(data)
	modifiedMarker[len(accountMagic)-1] = '2'
	if _, err := openAccount(key, modifiedMarker); !errors.Is(err, ErrEnvelope) {
		t.Errorf("modified format marker: %v", err)
	}
	for _, index := range []int{3, 4, 5, 21, len(data) - 1} {
		bad := bytes.Clone(data)
		bad[index] ^= 1
		if _, err := openAccount(key, bad); !errors.Is(err, ErrEnvelope) {
			t.Errorf("modified byte %d: %v", index, err)
		}
	}
	for i := range data {
		if _, err := openAccount(key, data[:i]); err == nil {
			t.Errorf("truncated at %d: %v", i, err)
		}
	}
	if _, err := openAccount(bytes.Repeat([]byte{1}, fileapi.AccountKeySize), data); !errors.Is(err, ErrEnvelope) {
		t.Errorf("wrong key: %v", err)
	}
	derived, err := accountFileKey("magenta", key)
	if err != nil {
		t.Fatal(err)
	}
	// Authenticate an altered IV to exercise both padding checks after MAC verification.
	for _, index := range []int{5 + 15, 5 + 14} {
		payload := bytes.Clone(data[:len(data)-32])
		if index == 5+15 {
			payload[index] ^= 5 // Five padding bytes become zero.
		} else {
			payload[index] ^= 1
		}
		mac := streamMAC(2, derived)
		mac.Write(payload)
		bad := append(payload, mac.Sum(nil)...)
		if _, err := openAccount(key, bad); !errors.Is(err, ErrEnvelope) {
			t.Errorf("bad padding at %d: %v", index, err)
		}
	}
}

func TestFileInvalidArguments(t *testing.T) {
	key := make([]byte, fileapi.AccountKeySize)
	if err := SealAccountStream("invalid", key, bytes.NewReader(nil), new(bytes.Buffer)); err == nil {
		t.Error("unknown algorithm accepted")
	}
	if err := SealAccountStream("magenta", key[:1], bytes.NewReader(nil), new(bytes.Buffer)); err == nil {
		t.Error("invalid account key accepted for sealing")
	}
	valid := sealAccount(t, "magenta", key, nil)
	if _, err := openAccount(key[:1], valid); err == nil {
		t.Error("invalid account key accepted for reception")
	}
}

func sealAccount(t *testing.T, name string, key, plain []byte) []byte {
	t.Helper()
	var dst bytes.Buffer
	if err := SealAccountStream(name, key, bytes.NewReader(plain), &dst); err != nil {
		t.Fatal(err)
	}
	return dst.Bytes()
}

func openAccount(key, envelope []byte) ([]byte, error) {
	var dst bytes.Buffer
	err := ReceiveAccount(key, bytes.NewReader(envelope), &dst)
	return dst.Bytes(), err
}
