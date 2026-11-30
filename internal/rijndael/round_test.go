package rijndael

import (
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func TestRoundApplyValidation(t *testing.T) {
	r := NewRound(false)
	for _, n := range []int{0, 1, 8, 15, 17, 20, 23, 25, 31, 33, 64} {
		if _, err := r.Apply(make([]byte, n), make([]byte, n)); err == nil {
			t.Errorf("Apply with a %d-byte state succeeded, want error", n)
		} else if !strings.HasPrefix(err.Error(), "rijndael: ") {
			t.Errorf("Apply with a %d-byte state: error %q is not prefixed", n, err)
		}
	}
	for _, stateLen := range []int{BlockSize128, BlockSize192, BlockSize256} {
		state := make([]byte, stateLen)
		for _, keyLen := range []int{0, stateLen - 1, stateLen + 1, 2 * stateLen} {
			if _, err := r.Apply(state, make([]byte, keyLen)); err == nil {
				t.Errorf("Apply with a %d-byte state and %d-byte key succeeded, want error",
					stateLen, keyLen)
			} else if !strings.Contains(err.Error(), "round key must be") {
				t.Errorf("Apply with a %d-byte round key: unexpected error %q", keyLen, err)
			}
		}
	}
}

func TestRoundApplyDoesNotMutateInputs(t *testing.T) {
	rng := rand.New(rand.NewSource(20))
	for _, blockSize := range blockSizes {
		c := mustCipher(t, blockSize, blockSize, 0x1B)
		state := randomBytes(rng, blockSize)
		roundKey := randomBytes(rng, blockSize)
		stateSnapshot := append([]byte(nil), state...)
		keySnapshot := append([]byte(nil), roundKey...)

		out, err := c.Round(false).Apply(state, roundKey)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if !bytes.Equal(state, stateSnapshot) {
			t.Fatalf("Apply modified the state: %x, want %x", state, stateSnapshot)
		}
		if !bytes.Equal(roundKey, keySnapshot) {
			t.Fatalf("Apply modified the round key: %x, want %x", roundKey, keySnapshot)
		}
		if len(out) != blockSize {
			t.Fatalf("Apply returned %d bytes, want %d", len(out), blockSize)
		}

		// A fresh output slice is returned.
		out[0] ^= 0xFF
		again, err := c.Round(false).Apply(state, roundKey)
		if err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if again[0] == out[0] {
			t.Fatal("Apply returned an aliased slice")
		}
	}
}

func TestRoundFinalDiffersFromNonFinal(t *testing.T) {
	rng := rand.New(rand.NewSource(21))
	for _, blockSize := range blockSizes {
		c := mustCipher(t, blockSize, blockSize, 0x1B)
		state := randomBytes(rng, blockSize)
		roundKey := randomBytes(rng, blockSize)

		ordinary, err := c.Round(false).Apply(state, roundKey)
		if err != nil {
			t.Fatalf("Apply(false): %v", err)
		}
		final, err := c.Round(true).Apply(state, roundKey)
		if err != nil {
			t.Fatalf("Apply(true): %v", err)
		}
		if bytes.Equal(ordinary, final) {
			t.Fatalf("block %d: final and non-final rounds produced the same output", blockSize)
		}
	}
}

// TestRoundCompositionMatchesEncrypt rebuilds the whole cipher from Round.Apply
// calls and compares the result with Cipher.Encrypt for every block and key
// size and two moduli. This checks that the round type applies the configured
// field and the correct last-round variant.
func TestRoundCompositionMatchesEncrypt(t *testing.T) {
	rng := rand.New(rand.NewSource(22))
	for _, blockSize := range blockSizes {
		for _, keySize := range keySizes {
			for _, modulus := range []byte{0x1B, 0x1D} {
				name := fmt.Sprintf("block%d/key%d/mod%02x", blockSize*8, keySize*8, modulus)
				t.Run(name, func(t *testing.T) {
					c := mustCipher(t, blockSize, keySize, modulus)
					key := randomBytes(rng, keySize)
					if err := c.SetKey(key); err != nil {
						t.Fatalf("SetKey: %v", err)
					}
					roundKeys, err := c.ExpandKey(key)
					if err != nil {
						t.Fatalf("ExpandKey: %v", err)
					}

					plain := randomBytes(rng, blockSize)
					want := encrypt(t, c, plain)

					state := append([]byte(nil), plain...)
					addRoundKey(state, roundKeys[0])
					for round := 1; round <= c.nr; round++ {
						state, err = c.Round(round == c.nr).Apply(state, roundKeys[round])
						if err != nil {
							t.Fatalf("Round %d Apply: %v", round, err)
						}
					}
					if !bytes.Equal(state, want) {
						t.Fatalf("round composition = %x, Encrypt = %x", state, want)
					}
				})
			}
		}
	}
}

func TestNewRoundMatchesAESField(t *testing.T) {
	rng := rand.New(rand.NewSource(23))
	for _, blockSize := range blockSizes {
		c := mustCipher(t, blockSize, blockSize, AESModulus)
		state := randomBytes(rng, blockSize)
		roundKey := randomBytes(rng, blockSize)

		for _, final := range []bool{false, true} {
			standalone, err := NewRound(final).Apply(state, roundKey)
			if err != nil {
				t.Fatalf("NewRound(%v).Apply: %v", final, err)
			}
			bound, err := c.Round(final).Apply(state, roundKey)
			if err != nil {
				t.Fatalf("Cipher.Round(%v).Apply: %v", final, err)
			}
			if !bytes.Equal(standalone, bound) {
				t.Fatalf("block %d, final=%v: NewRound uses a different field than the AES-modulus cipher",
					blockSize, final)
			}
		}
	}
}
