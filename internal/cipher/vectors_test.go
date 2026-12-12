package cipher_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"coursework/internal/cipher"
	"coursework/internal/macguffin"
	"coursework/internal/magenta"
)

func decode(t *testing.T, value string) []byte {
	t.Helper()
	data, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestKnownAnswer(t *testing.T) {
	// MacGuffin reference vectors and MAGENTA AES submission vectors as
	// transcribed at https://hawkynt.github.io/Cipher/docs/algorithms/block-ciphers/.
	for _, tt := range []struct {
		name                 string
		block                cipher.BlockCipher
		key, input, expected string
	}{
		{"MacGuffin/zero", &macguffin.Cipher{}, "00000000000000000000000000000000", "0000000000000000", "a560ae037fdc2db4"},
		{"MacGuffin/sequential", &macguffin.Cipher{}, "000102030405060708090a0b0c0d0e0f", "0001020304050607", "ddd524724dab18e8"},
		{"MacGuffin/ones", &macguffin.Cipher{}, "0123456789abcdeffedcba9876543210", "ffffffffffffffff", "3bdfbd66105c3664"},
		{"MAGENTA/128", &magenta.Cipher{}, "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0", "000102030405060708090a0b0c0d0e0f", "0909105491f0ef3d363eae828a504e2b"},
		{"MAGENTA/192", &magenta.Cipher{}, "800000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "588ebee01ddf366998f50d3ff58beaec"},
		{"MAGENTA/256", &magenta.Cipher{}, "8000000000000000000000000000000000000000000000000000000000000000", "00000000000000000000000000000000", "9a199e39c2df1f1c17cea243f8e5147e"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			key, input, expected := decode(t, tt.key), decode(t, tt.input), decode(t, tt.expected)
			if err := tt.block.SetKey(make([]byte, len(key))); err != nil {
				t.Fatal(err)
			}
			if err := tt.block.SetKey(key); err != nil {
				t.Fatal(err)
			}
			clear(key)
			if err := tt.block.SetKey(nil); !errors.Is(err, cipher.ErrKeySize) {
				t.Fatalf("invalid key: %v", err)
			}
			got, err := tt.block.Encrypt(input)
			if err != nil || !bytes.Equal(got, expected) {
				t.Errorf("Encrypt = %x, %v; want %x", got, err, expected)
			}
			got, err = tt.block.Decrypt(expected)
			if err != nil || !bytes.Equal(got, input) {
				t.Errorf("Decrypt = %x, %v; want %x", got, err, input)
			}
		})
	}
}

func TestBlockValidation(t *testing.T) {
	for _, block := range []cipher.BlockCipher{&macguffin.Cipher{}, &magenta.Cipher{}} {
		for _, action := range []func([]byte) ([]byte, error){block.Encrypt, block.Decrypt} {
			if _, err := action(nil); !errors.Is(err, cipher.ErrBlockSize) {
				t.Errorf("invalid block: %v", err)
			}
			if _, err := action(make([]byte, block.BlockSize())); !errors.Is(err, cipher.ErrNoKey) {
				t.Errorf("missing key: %v", err)
			}
		}
	}
}
