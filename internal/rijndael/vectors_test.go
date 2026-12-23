package rijndael

import (
	"bytes"
	"testing"
)

// kat is a known-answer test vector: a key, a plaintext and the expected
// ciphertext for one block and key size.
type kat struct {
	name       string
	blockSize  int
	keySize    int
	modulus    byte
	key        string
	plaintext  string
	ciphertext string
}

// katVectors holds the Rijndael known-answer vectors for the AES reduction
// polynomial 0x1B. Each ciphertext must also decrypt back to the plaintext.
//
// The block-256/key-192 row appeared in the initial assignment table with the
// ciphertext 514f93fb...; that value belongs to the 20-byte (160-bit) key
// "2b7e151628aed2a6abf7158809cf4f3c762e7160" in BouncyCastle's variable-key
// vector set and 160-bit keys are not supported by this package. The value
// below was cross-checked against the NIST-submitted Barreto/Rijmen reference
// implementation (rijndael-alg-ref.c v2.0), which reproduces all nine rows.
var katVectors = []kat{
	{
		name:       "FIPS-197 C.1 block128/key128",
		blockSize:  BlockSize128,
		keySize:    KeySize128,
		modulus:    0x1B,
		key:        "000102030405060708090a0b0c0d0e0f",
		plaintext:  "00112233445566778899aabbccddeeff",
		ciphertext: "69c4e0d86a7b0430d8cdb78070b4c55a",
	},
	{
		name:       "FIPS-197 C.2 block128/key192",
		blockSize:  BlockSize128,
		keySize:    KeySize192,
		modulus:    0x1B,
		key:        "000102030405060708090a0b0c0d0e0f1011121314151617",
		plaintext:  "00112233445566778899aabbccddeeff",
		ciphertext: "dda97ca4864cdfe06eaf70a0ec0d7191",
	},
	{
		name:       "FIPS-197 C.3 block128/key256",
		blockSize:  BlockSize128,
		keySize:    KeySize256,
		modulus:    0x1B,
		key:        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
		plaintext:  "00112233445566778899aabbccddeeff",
		ciphertext: "8ea2b7ca516745bfeafc49904b496089",
	},
	{
		name:       "Rijndael block192/key128",
		blockSize:  BlockSize192,
		keySize:    KeySize128,
		modulus:    0x1B,
		key:        "2b7e151628aed2a6abf7158809cf4f3c",
		plaintext:  "3243f6a8885a308d313198a2e03707344a4093822299f31d",
		ciphertext: "b24d275489e82bb8f7375e0d5fcdb1f481757c538b65148a",
	},
	{
		name:       "Rijndael block192/key192",
		blockSize:  BlockSize192,
		keySize:    KeySize192,
		modulus:    0x1B,
		key:        "2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da5",
		plaintext:  "3243f6a8885a308d313198a2e03707344a4093822299f31d",
		ciphertext: "725ae43b5f3161de806a7c93e0bca93c967ec1ae1b71e1cf",
	},
	{
		name:       "Rijndael block192/key256",
		blockSize:  BlockSize192,
		keySize:    KeySize256,
		modulus:    0x1B,
		key:        "2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfe",
		plaintext:  "3243f6a8885a308d313198a2e03707344a4093822299f31d",
		ciphertext: "0ebacf199e3315c2e34b24fcc7c46ef4388aa475d66c194c",
	},
	{
		name:       "Rijndael block256/key128",
		blockSize:  BlockSize256,
		keySize:    KeySize128,
		modulus:    0x1B,
		key:        "2b7e151628aed2a6abf7158809cf4f3c",
		plaintext:  "3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8",
		ciphertext: "7d15479076b69a46ffb3b3beae97ad8313f622f67fedb487de9f06b9ed9c8f19",
	},
	{
		name:       "Rijndael block256/key192",
		blockSize:  BlockSize256,
		keySize:    KeySize192,
		modulus:    0x1B,
		key:        "2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da5",
		plaintext:  "3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8",
		ciphertext: "5d7101727bb25781bf6715b0e6955282b9610e23a43c2eb062699f0ebf5887b2",
	},
	{
		name:       "Rijndael block256/key256",
		blockSize:  BlockSize256,
		keySize:    KeySize256,
		modulus:    0x1B,
		key:        "2b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfe",
		plaintext:  "3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8",
		ciphertext: "a49406115dfb30a40418aafa4869b7c6a886ff31602a7dd19c889dc64f7e4e7a",
	},
}

// independentKatVectors are vectors from Catacomb's Rijndael test data, an
// implementation that is independent of this one, limited to the cases that
// agree with the Barreto/Rijmen reference code.
var independentKatVectors = []kat{
	{
		name:       "Catacomb block192/key128",
		blockSize:  BlockSize192,
		keySize:    KeySize128,
		modulus:    0x1B,
		key:        "01000000000000000000000000000000",
		plaintext:  "023a67f4591abd1dc00c5abebebe0397a3b347451ad3112d",
		ciphertext: "7ff75c2eeefa7f368c8a8b4520696533bff5aba750f61004",
	},
	{
		name:       "Catacomb block256/key128",
		blockSize:  BlockSize256,
		keySize:    KeySize128,
		modulus:    0x1B,
		key:        "01000000000000000000000000000000",
		plaintext:  "0d166d15e764fb6bc005df25b169d93f1cc03580e9dd4a19c4bd7cd32e6ca03b",
		ciphertext: "a8dcbf6ab9a5d693428c82d2de78a4fecd75573d00d25a1cd7723a3897521c4c",
	},
}

func TestKnownAnswerVectors(t *testing.T) {
	runKatVectors(t, katVectors)
}

func TestIndependentKnownAnswerVectors(t *testing.T) {
	runKatVectors(t, independentKatVectors)
}

func runKatVectors(t *testing.T, vectors []kat) {
	t.Helper()
	for _, v := range vectors {
		v := v
		t.Run(v.name, func(t *testing.T) {
			key := mustHex(t, v.key)
			plain := mustHex(t, v.plaintext)
			want := mustHex(t, v.ciphertext)

			c := mustCipher(t, v.blockSize, v.keySize, v.modulus)
			if err := c.SetKey(key); err != nil {
				t.Fatalf("SetKey: %v", err)
			}
			got, err := c.Encrypt(plain)
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("Encrypt = %x, want %x", got, want)
			}

			back, err := c.Decrypt(want)
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if !bytes.Equal(back, plain) {
				t.Fatalf("Decrypt(%x) = %x, want %x", want, back, plain)
			}

			// The same ciphertext must result from installing separately
			// expanded round keys.
			expanded, err := c.ExpandKey(key)
			if err != nil {
				t.Fatalf("ExpandKey: %v", err)
			}
			other := mustCipher(t, v.blockSize, v.keySize, v.modulus)
			if err := other.SetRoundKeys(expanded); err != nil {
				t.Fatalf("SetRoundKeys: %v", err)
			}
			reused, err := other.Encrypt(plain)
			if err != nil {
				t.Fatalf("Encrypt with reused round keys: %v", err)
			}
			if !bytes.Equal(reused, want) {
				t.Fatalf("Encrypt with reused round keys = %x, want %x", reused, want)
			}
		})
	}
}
