package rijndael

import (
	"bytes"
	"fmt"
	"math/rand"
	"strings"
	"testing"

	"coursework/internal/gf256"
)

func TestExpandKeyShape(t *testing.T) {
	rng := rand.New(rand.NewSource(10))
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
		name := fmt.Sprintf("block%d/key%d", tc.blockSize*8, tc.keySize*8)
		t.Run(name, func(t *testing.T) {
			c := mustCipher(t, tc.blockSize, tc.keySize, 0x1B)
			key := randomBytes(rng, tc.keySize)
			roundKeys, err := c.ExpandKey(key)
			if err != nil {
				t.Fatalf("ExpandKey: %v", err)
			}
			if want := tc.wantNr + 1; len(roundKeys) != want {
				t.Fatalf("ExpandKey returned %d round keys, want %d", len(roundKeys), want)
			}
			for i, rk := range roundKeys {
				if len(rk) != tc.blockSize {
					t.Fatalf("round key %d has %d bytes, want %d", i, len(rk), tc.blockSize)
				}
			}
			// The first round keys, concatenated, start with the raw key: the
			// schedule words are appended sequentially, so the input key is
			// the prefix of the flattened round-key stream. (When the key is
			// larger than the block, the tail of the key spills into round
			// key 1.)
			take := tc.keySize
			var head []byte
			for _, rk := range roundKeys {
				if take == 0 {
					break
				}
				n := min(take, len(rk))
				head = append(head, rk[:n]...)
				take -= n
			}
			if !bytes.Equal(head, key) {
				t.Fatalf("flattened round-key prefix = %x, want the input key %x", head, key)
			}
		})
	}
}

func TestExpandKeyWrongKeyLength(t *testing.T) {
	c := mustCipher(t, BlockSize128, KeySize192, 0x1B)
	for _, n := range []int{0, 1, KeySize128, KeySize192 - 1, KeySize192 + 1, KeySize256} {
		if _, err := c.ExpandKey(make([]byte, n)); err == nil {
			t.Errorf("ExpandKey with %d-byte key succeeded, want error", n)
		} else if !strings.HasPrefix(err.Error(), "rijndael: ") || !strings.Contains(err.Error(), "key must be") {
			t.Errorf("ExpandKey with %d-byte key: unexpected error %q", n, err)
		}
	}
}

func TestExpandKeyDeterministic(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	c := mustCipher(t, BlockSize256, KeySize192, 0x1D)
	key := randomBytes(rng, KeySize192)
	first, err := c.ExpandKey(key)
	if err != nil {
		t.Fatalf("ExpandKey: %v", err)
	}
	second, err := c.ExpandKey(key)
	if err != nil {
		t.Fatalf("ExpandKey: %v", err)
	}
	if len(first) != len(second) {
		t.Fatalf("ExpandKey returned %d then %d round keys", len(first), len(second))
	}
	for i := range first {
		if !bytes.Equal(first[i], second[i]) {
			t.Fatalf("ExpandKey is not deterministic: round key %d differs", i)
		}
	}
}

func TestExpandKeyDoesNotInstallKey(t *testing.T) {
	rng := rand.New(rand.NewSource(12))
	c := mustCipher(t, BlockSize128, KeySize128, 0x1B)
	if err := c.SetKey(randomBytes(rng, KeySize128)); err != nil {
		t.Fatalf("SetKey: %v", err)
	}
	plain := randomBytes(rng, BlockSize128)
	before := encrypt(t, c, plain)

	if _, err := c.ExpandKey(randomBytes(rng, KeySize128)); err != nil {
		t.Fatalf("ExpandKey: %v", err)
	}
	after := encrypt(t, c, plain)
	if !bytes.Equal(before, after) {
		t.Fatalf("ExpandKey changed the installed key: %x before, %x after", before, after)
	}

	// On a fresh cipher ExpandKey alone must not make Encrypt usable.
	fresh := mustCipher(t, BlockSize128, KeySize128, 0x1B)
	if _, err := fresh.ExpandKey(randomBytes(rng, KeySize128)); err != nil {
		t.Fatalf("ExpandKey: %v", err)
	}
	if _, err := fresh.Encrypt(plain); err == nil {
		t.Fatal("Encrypt succeeded after ExpandKey without SetRoundKeys, want error")
	}
}

func TestSetKeyEqualsExpandThenSetRoundKeys(t *testing.T) {
	rng := rand.New(rand.NewSource(13))
	for _, blockSize := range blockSizes {
		for _, keySize := range keySizes {
			for _, modulus := range []byte{0x1B, 0x2B} {
				name := fmt.Sprintf("block%d/key%d/mod%02x", blockSize*8, keySize*8, modulus)
				t.Run(name, func(t *testing.T) {
					key := randomBytes(rng, keySize)
					plain := randomBytes(rng, blockSize)

					direct := mustCipher(t, blockSize, keySize, modulus)
					if err := direct.SetKey(key); err != nil {
						t.Fatalf("SetKey: %v", err)
					}
					want := encrypt(t, direct, plain)

					expanded := mustCipher(t, blockSize, keySize, modulus)
					roundKeys, err := expanded.ExpandKey(key)
					if err != nil {
						t.Fatalf("ExpandKey: %v", err)
					}
					if err := expanded.SetRoundKeys(roundKeys); err != nil {
						t.Fatalf("SetRoundKeys: %v", err)
					}
					got := encrypt(t, expanded, plain)
					if !bytes.Equal(got, want) {
						t.Fatalf("ExpandKey+SetRoundKeys = %x, SetKey = %x", got, want)
					}

					// Repeated use of the same installed round keys is
					// deterministic.
					again := encrypt(t, expanded, plain)
					if !bytes.Equal(again, want) {
						t.Fatalf("second Encrypt = %x, want %x", again, want)
					}
					back := decrypt(t, expanded, want)
					if !bytes.Equal(back, plain) {
						t.Fatalf("Decrypt = %x, want %x", back, plain)
					}
				})
			}
		}
	}
}

func TestSetRoundKeysValidation(t *testing.T) {
	c := mustCipher(t, BlockSize128, KeySize128, 0x1B)
	block := make([]byte, BlockSize128)

	validShape := func(n int) [][]byte {
		keys := make([][]byte, n)
		for i := range keys {
			keys[i] = make([]byte, BlockSize128)
		}
		return keys
	}

	bad := [][][]byte{
		nil,
		validShape(c.nr),     // too few
		validShape(c.nr + 2), // too many
	}
	wrongLength := validShape(c.nr + 1)
	wrongLength[3] = make([]byte, BlockSize128-1)
	bad = append(bad, wrongLength)
	wrongLength = validShape(c.nr + 1)
	wrongLength[7] = make([]byte, BlockSize128+1)
	bad = append(bad, wrongLength)
	nilEntry := validShape(c.nr + 1)
	nilEntry[0] = nil
	bad = append(bad, nilEntry)

	for i, roundKeys := range bad {
		if err := c.SetRoundKeys(roundKeys); err == nil {
			t.Errorf("case %d: SetRoundKeys succeeded, want error", i)
		} else if !strings.HasPrefix(err.Error(), "rijndael: ") {
			t.Errorf("case %d: error %q is not prefixed with \"rijndael: \"", i, err)
		}
		// A rejected installation must not have installed any usable keys.
		if _, err := c.Encrypt(block); err == nil {
			t.Errorf("case %d: Encrypt succeeded after a rejected SetRoundKeys, want error", i)
		}
	}
}

func TestSetRoundKeysKeepsPreviousKeyOnError(t *testing.T) {
	rng := rand.New(rand.NewSource(14))
	c := mustCipher(t, BlockSize192, KeySize256, 0x1B)
	if err := c.SetKey(randomBytes(rng, KeySize256)); err != nil {
		t.Fatalf("SetKey: %v", err)
	}
	plain := randomBytes(rng, BlockSize192)
	before := encrypt(t, c, plain)

	bad := make([][]byte, c.nr) // one round key too few
	for i := range bad {
		bad[i] = make([]byte, BlockSize192)
	}
	if err := c.SetRoundKeys(bad); err == nil {
		t.Fatal("SetRoundKeys with a wrong number of keys succeeded, want error")
	}

	after := encrypt(t, c, plain)
	if !bytes.Equal(before, after) {
		t.Fatalf("a rejected SetRoundKeys changed the installed key: %x before, %x after",
			before, after)
	}
}

func TestSetRoundKeysCopies(t *testing.T) {
	rng := rand.New(rand.NewSource(15))
	expander := mustCipher(t, BlockSize256, KeySize128, 0x1D)
	roundKeys, err := expander.ExpandKey(randomBytes(rng, KeySize128))
	if err != nil {
		t.Fatalf("ExpandKey: %v", err)
	}

	c := mustCipher(t, BlockSize256, KeySize128, 0x1D)
	if err := c.SetRoundKeys(roundKeys); err != nil {
		t.Fatalf("SetRoundKeys: %v", err)
	}
	plain := randomBytes(rng, BlockSize256)
	before := encrypt(t, c, plain)

	// Mutating the caller's slices must not affect the installed keys.
	for i := range roundKeys {
		for j := range roundKeys[i] {
			roundKeys[i][j] ^= 0xFF
		}
	}
	after := encrypt(t, c, plain)
	if !bytes.Equal(before, after) {
		t.Fatalf("mutating the caller's round keys changed the cipher: %x before, %x after",
			before, after)
	}
}

func TestExpandKeyDependsOnModulus(t *testing.T) {
	rng := rand.New(rand.NewSource(16))
	key := randomBytes(rng, KeySize192)

	aes := mustCipher(t, BlockSize256, KeySize192, 0x1B)
	other := mustCipher(t, BlockSize256, KeySize192, 0x1D)
	aesKeys, err := aes.ExpandKey(key)
	if err != nil {
		t.Fatalf("ExpandKey: %v", err)
	}
	otherKeys, err := other.ExpandKey(key)
	if err != nil {
		t.Fatalf("ExpandKey: %v", err)
	}

	// The leading words of the schedule are just the input key, so only round
	// keys that depend on the S-box or the round constants can differ. For
	// this block/key combination round key 1 already contains such words.
	differs := false
	for round := 1; round < len(aesKeys); round++ {
		if !bytes.Equal(aesKeys[round], otherKeys[round]) {
			differs = true
			break
		}
	}
	if !differs {
		t.Fatal("all round keys are identical for two different moduli; the configured field does not affect the key schedule")
	}
}

// TestExpandKeyMatchesWordSchedule recomputes the whole key schedule word by
// word with a separate, byte-slice based reference implementation and compares
// it with ExpandKey for every block/key size and several moduli. This checks
// the word layout, the extra SubWord rule for Nk > 6 and the round constants,
// which the reference derives by multiplying by x = 2 in a freshly created
// field with the same modulus.
func TestExpandKeyMatchesWordSchedule(t *testing.T) {
	rng := rand.New(rand.NewSource(17))
	for _, blockSize := range blockSizes {
		for _, keySize := range keySizes {
			for _, modulus := range []byte{0x1B, 0x1D, 0xF9} {
				name := fmt.Sprintf("block%d/key%d/mod%02x", blockSize*8, keySize*8, modulus)
				t.Run(name, func(t *testing.T) {
					c := mustCipher(t, blockSize, keySize, modulus)
					field, err := gf256.NewField(modulus)
					if err != nil {
						t.Fatalf("gf256.NewField(0x%02x): %v", modulus, err)
					}
					sbox := c.SBox()
					key := randomBytes(rng, keySize)
					roundKeys, err := c.ExpandKey(key)
					if err != nil {
						t.Fatalf("ExpandKey: %v", err)
					}

					nb := blockSize / 4
					nk := keySize / 4
					nr := max(nb, nk) + 6
					words := make([][4]byte, nb*(nr+1))
					for i := 0; i < nk; i++ {
						copy(words[i][:], key[4*i:4*i+4])
					}
					rcon := byte(1)
					for i := nk; i < len(words); i++ {
						temp := words[i-1]
						switch {
						case i%nk == 0:
							temp = [4]byte{sbox[temp[1]], sbox[temp[2]], sbox[temp[3]], sbox[temp[0]]}
							temp[0] ^= rcon
							rcon = field.Mul(rcon, 2)
						case nk > 6 && i%nk == 4:
							temp = [4]byte{sbox[temp[0]], sbox[temp[1]], sbox[temp[2]], sbox[temp[3]]}
						}
						for j := 0; j < 4; j++ {
							words[i][j] = words[i-nk][j] ^ temp[j]
						}
					}

					if len(roundKeys) != nr+1 {
						t.Fatalf("ExpandKey returned %d round keys, want %d", len(roundKeys), nr+1)
					}
					for round := 0; round <= nr; round++ {
						want := make([]byte, 0, blockSize)
						for w := 0; w < nb; w++ {
							want = append(want, words[round*nb+w][:]...)
						}
						if !bytes.Equal(roundKeys[round], want) {
							t.Fatalf("round key %d = %x, want %x", round, roundKeys[round], want)
						}
					}
				})
			}
		}
	}
}
