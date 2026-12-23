package rijndael

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"

	"coursework/internal/gf256"
)

// irreducibleModuli lists all 30 modulus bytes whose polynomial x^8+bits(m) is
// irreducible over GF(2). The list was generated independently by trial
// division and is cross-checked against gf256 in the tests.
var irreducibleModuli = []byte{
	0x1B, 0x1D, 0x2B, 0x2D, 0x39, 0x3F, 0x4D, 0x5F, 0x63, 0x65,
	0x69, 0x71, 0x77, 0x7B, 0x87, 0x8B, 0x8D, 0x9F, 0xA3, 0xA9,
	0xB1, 0xBD, 0xC3, 0xCF, 0xD7, 0xDD, 0xE7, 0xF3, 0xF5, 0xF9,
}

// reducibleModuli lists a few modulus bytes whose polynomial is reducible, so
// they cannot define a field.
var reducibleModuli = []byte{0x00, 0x01, 0x1A, 0x80, 0xFF}

// mustHex decodes a hexadecimal string or fails the test.
func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("rijndael: bad hex %q: %v", s, err)
	}
	return b
}

// mustCipher returns a cipher for the given parameters or fails the test.
func mustCipher(t *testing.T, blockSize, keySize int, modulus byte) *Cipher {
	t.Helper()
	c, err := New(blockSize, keySize, modulus)
	if err != nil {
		t.Fatalf("rijndael: New(%d, %d, 0x%02x): %v", blockSize, keySize, modulus, err)
	}
	return c
}

// randomBytes returns n random bytes from rng.
func randomBytes(rng *rand.Rand, n int) []byte {
	b := make([]byte, n)
	rng.Read(b)
	return b
}

// blockSizes is the list of supported block sizes.
var blockSizes = []int{BlockSize128, BlockSize192, BlockSize256}

// keySizes is the list of supported key sizes.
var keySizes = []int{KeySize128, KeySize192, KeySize256}

func TestNewValidation(t *testing.T) {
	for _, blockSize := range []int{-16, 0, 1, 8, 15, 17, 20, 31, 33, 64} {
		_, err := New(blockSize, KeySize128, 0x1B)
		if err == nil {
			t.Fatalf("New(blockSize=%d) succeeded, want error", blockSize)
		}
		if !strings.HasPrefix(err.Error(), "rijndael: ") {
			t.Fatalf("New(blockSize=%d) error %q is not prefixed with \"rijndael: \"", blockSize, err)
		}
		if !strings.Contains(err.Error(), "block size") {
			t.Fatalf("New(blockSize=%d) error %q does not mention block size", blockSize, err)
		}
	}
	for _, keySize := range []int{-16, 0, 1, 8, 15, 17, 20, 31, 33, 64} {
		_, err := New(BlockSize128, keySize, 0x1B)
		if err == nil {
			t.Fatalf("New(keySize=%d) succeeded, want error", keySize)
		}
		if !strings.HasPrefix(err.Error(), "rijndael: ") {
			t.Fatalf("New(keySize=%d) error %q is not prefixed with \"rijndael: \"", keySize, err)
		}
		if !strings.Contains(err.Error(), "key size") {
			t.Fatalf("New(keySize=%d) error %q does not mention key size", keySize, err)
		}
	}
}

func TestNewRejectsReducibleModulus(t *testing.T) {
	for _, modulus := range reducibleModuli {
		_, err := New(BlockSize128, KeySize128, modulus)
		if err == nil {
			t.Fatalf("New(modulus=0x%02x) succeeded, want error", modulus)
		}
		if !errors.Is(err, gf256.ErrReducibleModulus) {
			t.Fatalf("New(modulus=0x%02x) error %q does not wrap gf256.ErrReducibleModulus",
				modulus, err)
		}
		if !strings.HasPrefix(err.Error(), "rijndael: ") {
			t.Fatalf("New(modulus=0x%02x) error %q is not prefixed", modulus, err)
		}
	}
}

func TestNewAcceptsAllIrreducibleModuli(t *testing.T) {
	s := gf256.Service{}
	for _, modulus := range irreducibleModuli {
		if !s.IsIrreducible(modulus) {
			t.Fatalf("gf256.IsIrreducible(0x%02x) = false, want true", modulus)
		}
		if _, err := New(BlockSize128, KeySize128, modulus); err != nil {
			t.Fatalf("New(modulus=0x%02x): %v", modulus, err)
		}
	}
	for _, modulus := range reducibleModuli {
		if s.IsIrreducible(modulus) {
			t.Fatalf("gf256.IsIrreducible(0x%02x) = true, want false", modulus)
		}
	}
}

func TestSizes(t *testing.T) {
	cases := []struct {
		blockSize int
		keySize   int
		wantNr    int
	}{
		{BlockSize128, KeySize128, 10},
		{BlockSize128, KeySize192, 12},
		{BlockSize128, KeySize256, 14},
		{BlockSize192, KeySize128, 12},
		{BlockSize192, KeySize192, 12},
		{BlockSize192, KeySize256, 14},
		{BlockSize256, KeySize128, 14},
		{BlockSize256, KeySize192, 14},
		{BlockSize256, KeySize256, 14},
	}
	for _, tc := range cases {
		c := mustCipher(t, tc.blockSize, tc.keySize, 0x1B)
		if got := c.BlockSize(); got != tc.blockSize {
			t.Errorf("BlockSize() = %d, want %d", got, tc.blockSize)
		}
		if got := c.KeySize(); got != tc.keySize {
			t.Errorf("KeySize() = %d, want %d", got, tc.keySize)
		}
		if got := c.nr; got != tc.wantNr {
			t.Errorf("New(%d, %d).nr = %d, want %d", tc.blockSize, tc.keySize, got, tc.wantNr)
		}
	}
}

func TestAllBlockAndKeySizesRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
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
					for i := 0; i < 5; i++ {
						plain := randomBytes(rng, blockSize)
						ct, err := c.Encrypt(plain)
						if err != nil {
							t.Fatalf("Encrypt: %v", err)
						}
						if bytes.Equal(ct, plain) {
							t.Fatalf("ciphertext equals plaintext")
						}
						got, err := c.Decrypt(ct)
						if err != nil {
							t.Fatalf("Decrypt: %v", err)
						}
						if !bytes.Equal(got, plain) {
							t.Fatalf("Decrypt(Encrypt(x)) = %x, want %x", got, plain)
						}

						// Also check the opposite direction.
						other := randomBytes(rng, blockSize)
						back, err := c.Encrypt(decrypt(t, c, other))
						if err != nil {
							t.Fatalf("Encrypt(Decrypt(x)): %v", err)
						}
						if !bytes.Equal(back, other) {
							t.Fatalf("Encrypt(Decrypt(x)) = %x, want %x", back, other)
						}
					}
				})
			}
		}
	}
}

// encrypt encrypts b with c and fails the test on error.
func encrypt(t *testing.T, c *Cipher, b []byte) []byte {
	t.Helper()
	out, err := c.Encrypt(b)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	return out
}

// decrypt decrypts b with c and fails the test on error.
func decrypt(t *testing.T, c *Cipher, b []byte) []byte {
	t.Helper()
	out, err := c.Decrypt(b)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	return out
}

func TestEncryptDecryptInverses(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	for _, blockSize := range blockSizes {
		for _, keySize := range keySizes {
			for _, modulus := range []byte{0x1B, 0x39} {
				name := fmt.Sprintf("block%d/key%d/mod%02x", blockSize*8, keySize*8, modulus)
				t.Run(name, func(t *testing.T) {
					c := mustCipher(t, blockSize, keySize, modulus)
					if err := c.SetKey(randomBytes(rng, keySize)); err != nil {
						t.Fatalf("SetKey: %v", err)
					}
					for i := 0; i < 10; i++ {
						x := randomBytes(rng, blockSize)
						ct := encrypt(t, c, x)
						if got := decrypt(t, c, ct); !bytes.Equal(got, x) {
							t.Fatalf("Decrypt(Encrypt(x)) = %x, want %x", got, x)
						}
						if got := encrypt(t, c, decrypt(t, c, x)); !bytes.Equal(got, x) {
							t.Fatalf("Encrypt(Decrypt(x)) = %x, want %x", got, x)
						}
					}
				})
			}
		}
	}
}

func TestEncryptDecryptDoNotMutateInput(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	for _, blockSize := range blockSizes {
		c := mustCipher(t, blockSize, blockSize, 0x1B)
		if err := c.SetKey(randomBytes(rng, blockSize)); err != nil {
			t.Fatalf("SetKey: %v", err)
		}
		plain := randomBytes(rng, blockSize)
		snapshot := append([]byte(nil), plain...)

		ct, err := c.Encrypt(plain)
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		if !bytes.Equal(plain, snapshot) {
			t.Fatalf("Encrypt modified its input: %x, want %x", plain, snapshot)
		}

		snapshot = append(snapshot[:0], plain...)
		ctSnapshot := append([]byte(nil), ct...)
		pt, err := c.Decrypt(ct)
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if !bytes.Equal(ct, ctSnapshot) {
			t.Fatalf("Decrypt modified its input: %x, want %x", ct, ctSnapshot)
		}
		if !bytes.Equal(pt, plain) {
			t.Fatalf("Decrypt(Encrypt(x)) = %x, want %x", pt, plain)
		}

		// The returned slices are fresh: mutating them must not affect the
		// next call.
		again := encrypt(t, c, plain)
		again[0] ^= 0xFF
		third := encrypt(t, c, plain)
		if !bytes.Equal(third, ct) {
			t.Fatalf("Encrypt is not deterministic after mutating a previous result")
		}
	}
}

func TestEncryptDecryptWithoutKey(t *testing.T) {
	c := mustCipher(t, BlockSize128, KeySize128, 0x1B)
	block := make([]byte, BlockSize128)
	if _, err := c.Encrypt(block); err == nil {
		t.Fatal("Encrypt without a key succeeded, want error")
	} else if !strings.Contains(err.Error(), "key is not set") {
		t.Fatalf("Encrypt without key: error %q does not mention an unset key", err)
	}
	if _, err := c.Decrypt(block); err == nil {
		t.Fatal("Decrypt without a key succeeded, want error")
	} else if !strings.Contains(err.Error(), "key is not set") {
		t.Fatalf("Decrypt without key: error %q does not mention an unset key", err)
	}

	// A failed SetKey must leave the cipher without installed keys.
	if err := c.SetKey(make([]byte, KeySize128-1)); err == nil {
		t.Fatal("SetKey with a short key succeeded, want error")
	}
	if _, err := c.Encrypt(block); err == nil {
		t.Fatal("Encrypt succeeded after a failed SetKey, want error")
	}
}

func TestEncryptDecryptWrongBlockLength(t *testing.T) {
	rng := rand.New(rand.NewSource(4))
	for _, blockSize := range blockSizes {
		c := mustCipher(t, blockSize, BlockSize128, 0x1B)
		if err := c.SetKey(randomBytes(rng, KeySize128)); err != nil {
			t.Fatalf("SetKey: %v", err)
		}
		badLengths := []int{0, 1, 4, blockSize - 1, blockSize + 1, 2 * blockSize}
		for _, n := range badLengths {
			if n < 0 {
				continue
			}
			block := make([]byte, n)
			if _, err := c.Encrypt(block); err == nil {
				t.Errorf("Encrypt with %d-byte block succeeded, want error", n)
			} else if !strings.Contains(err.Error(), "expected") {
				t.Errorf("Encrypt with %d-byte block: error %q", n, err)
			}
			if _, err := c.Decrypt(block); err == nil {
				t.Errorf("Decrypt with %d-byte block succeeded, want error", n)
			} else if !strings.Contains(err.Error(), "expected") {
				t.Errorf("Decrypt with %d-byte block: error %q", n, err)
			}
		}
	}
}

func TestRepeatedEncryptionIsDeterministic(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	c := mustCipher(t, BlockSize256, KeySize192, 0x1D)
	if err := c.SetKey(randomBytes(rng, KeySize192)); err != nil {
		t.Fatalf("SetKey: %v", err)
	}
	a := randomBytes(rng, BlockSize256)
	b := randomBytes(rng, BlockSize256)
	firstA := encrypt(t, c, a)
	_ = encrypt(t, c, b)
	secondA := encrypt(t, c, a)
	if !bytes.Equal(firstA, secondA) {
		t.Fatalf("Encrypt is not deterministic: %x then %x", firstA, secondA)
	}
}

func TestAllIrreducibleModuliRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewSource(6))
	key := randomBytes(rng, KeySize128)
	plain := randomBytes(rng, BlockSize128)
	ciphertexts := make(map[string]byte, len(irreducibleModuli))

	for _, modulus := range irreducibleModuli {
		c := mustCipher(t, BlockSize128, KeySize128, modulus)
		if err := c.SetKey(key); err != nil {
			t.Fatalf("modulus 0x%02x: SetKey: %v", modulus, err)
		}
		ct := encrypt(t, c, plain)
		got := decrypt(t, c, ct)
		if !bytes.Equal(got, plain) {
			t.Fatalf("modulus 0x%02x: Decrypt(Encrypt(x)) = %x, want %x", modulus, got, plain)
		}
		ciphertexts[string(ct)] = modulus
	}

	if len(ciphertexts) < 2 {
		t.Fatalf("all %d irreducible moduli produced the same ciphertext; the modulus does not affect the cipher",
			len(irreducibleModuli))
	}
	t.Logf("%d distinct ciphertexts for the same key and block across %d moduli",
		len(ciphertexts), len(irreducibleModuli))
}

func TestDifferentModuliDifferentCiphertext(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	key := randomBytes(rng, KeySize128)
	plain := randomBytes(rng, BlockSize128)

	encryptWith := func(modulus byte) []byte {
		c := mustCipher(t, BlockSize128, KeySize128, modulus)
		if err := c.SetKey(key); err != nil {
			t.Fatalf("modulus 0x%02x: SetKey: %v", modulus, err)
		}
		return encrypt(t, c, plain)
	}

	aes := encryptWith(0x1B)
	other := encryptWith(0x1D)
	if bytes.Equal(aes, other) {
		t.Fatalf("ciphertexts with modulus 0x1B and 0x1D are equal: %x", aes)
	}
}

func TestBlockSizeKeySizeCombinationsWithAllModuli(t *testing.T) {
	// A compact sweep: every supported block/key combination, crossed with a
	// few different irreducible moduli.
	rng := rand.New(rand.NewSource(8))
	for _, blockSize := range blockSizes {
		for _, keySize := range keySizes {
			for _, modulus := range []byte{0x1B, 0x87, 0xF9} {
				c := mustCipher(t, blockSize, keySize, modulus)
				if err := c.SetKey(randomBytes(rng, keySize)); err != nil {
					t.Fatalf("block %d key %d modulus 0x%02x: SetKey: %v",
						blockSize, keySize, modulus, err)
				}
				plain := randomBytes(rng, blockSize)
				ct := encrypt(t, c, plain)
				if got := decrypt(t, c, ct); !bytes.Equal(got, plain) {
					t.Fatalf("block %d key %d modulus 0x%02x: round trip failed",
						blockSize, keySize, modulus)
				}
			}
		}
	}
}

func TestConcurrentUse(t *testing.T) {
	rng := rand.New(rand.NewSource(9))
	c := mustCipher(t, BlockSize128, KeySize256, 0x1B)
	if err := c.SetKey(randomBytes(rng, KeySize256)); err != nil {
		t.Fatalf("SetKey: %v", err)
	}
	plain := randomBytes(rng, BlockSize128)
	wantCT := encrypt(t, c, plain)

	const goroutines = 8
	const iterations = 25

	// Pre-generate the keys so that the concurrent part does not touch the
	// non-thread-safe test RNG.
	keys := make([][]byte, iterations)
	for i := range keys {
		keys[i] = randomBytes(rng, KeySize256)
	}

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				ct, err := c.Encrypt(plain)
				if err != nil {
					t.Errorf("Encrypt: %v", err)
					return
				}
				if !bytes.Equal(ct, wantCT) {
					t.Errorf("Encrypt = %x, want %x", ct, wantCT)
					return
				}
				back, err := c.Decrypt(wantCT)
				if err != nil {
					t.Errorf("Decrypt: %v", err)
					return
				}
				if !bytes.Equal(back, plain) {
					t.Errorf("Decrypt = %x, want %x", back, plain)
					return
				}
				if _, err := c.ExpandKey(keys[i]); err != nil {
					t.Errorf("ExpandKey: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestConcurrentSBoxInitialization(t *testing.T) {
	// Concurrent first use of the S-box cache for several moduli must be
	// race free (run with -race).
	var wg sync.WaitGroup
	for _, modulus := range irreducibleModuli {
		modulus := modulus
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := New(BlockSize128, KeySize128, modulus)
			if err != nil {
				t.Errorf("New(modulus 0x%02x): %v", modulus, err)
				return
			}
			if len(c.SBox()) != 256 {
				t.Errorf("SBox() has wrong length for modulus 0x%02x", modulus)
			}
			if len(c.InvSBox()) != 256 {
				t.Errorf("InvSBox() has wrong length for modulus 0x%02x", modulus)
			}
		}()
	}
	wg.Wait()
}
