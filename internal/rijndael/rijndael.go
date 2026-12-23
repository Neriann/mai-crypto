// Package rijndael implements the Rijndael block cipher, the design that
// became AES, generalized to the full range of block and key sizes defined by
// the Rijndael specification.
//
// # Support matrix
//
// The block size may be 128, 192 or 256 bits ([BlockSize128], [BlockSize192],
// [BlockSize256]) and the key size may be 128, 192 or 256 bits ([KeySize128],
// [KeySize192], [KeySize256]); all nine combinations are supported. Following
// the Rijndael specification, a cipher with Nb = blockSize/4 columns, Nk =
// keySize/4 words and Nr = max(Nb, Nk) + 6 rounds is constructed:
//
//	block 128/192/256, key 128 -> Nb 4/6/8, Nk 4, Nr 10/12/14
//	block 128/192/256, key 192 -> Nb 4/6/8, Nk 6, Nr 12/12/14
//	block 128/192/256, key 256 -> Nb 4/6/8, Nk 8, Nr 14/14/14
//
// # Configurable reduction polynomial
//
// Unlike AES, which fixes the reduction polynomial x^8 + x^4 + x^3 + x + 1
// (modulus byte 0x1B), this package takes the modulus of the field GF(2^8) as
// a constructor argument. The modulus influences the whole cipher: the
// S-boxes are computed from field inversion, the round constants are derived
// by repeatedly multiplying by x = 2 in the configured field, and MixColumns
// and InvMixColumns use the configured multiplication. All 30 irreducible
// degree-eight polynomials are accepted; [New] rejects reducible ones with an
// error wrapping [gf256.ErrReducibleModulus].
//
// # State mapping
//
// The cipher works on byte slices directly, so no transposition step is
// needed. A state byte at row r (0..3) and column c (0..Nb-1) is stored at
// index i = r + 4*c; in particular the first four input bytes form the first
// column of the state, matching the usual column-major encoding of Rijndael
// test vectors. A round key holds Nb four-byte words back to back, so
// roundKey[4*c+r] is the key byte for state row r and column c, exactly the
// layout of (Nr+1)*Nb consecutive key-schedule words flattened.
//
// # lab1 interfaces
//
// [Cipher] implements [cipher.BlockCipher] (SetKey, Encrypt, Decrypt,
// BlockSize) and [cipher.KeyExpander] (ExpandKey). [Round] implements
// [cipher.RoundTransformer] for one forward Rijndael round. Compile-time
// assertions in this file pin those interfaces down.
//
// # Round-key reuse
//
// ExpandKey produces Nr+1 round keys of BlockSize bytes each and does not
// touch the installed key material. SetRoundKeys installs previously expanded
// round keys (they are copied), and SetKey is simply ExpandKey followed by
// SetRoundKeys. Encrypt and Decrypt use only the installed round keys and
// never re-run the key schedule, so many blocks can be processed per
// expansion.
//
// # S-boxes
//
// The S-boxes are not built by [New]. They are computed lazily on first
// actual use and cached per modulus for the lifetime of the process, shared
// by all ciphers with the same modulus. The cache is protected by a mutex, so
// concurrent first use is safe.
//
// # Thread safety
//
// A Cipher is safe for concurrent use by multiple goroutines for Encrypt,
// Decrypt, SBox, InvSBox and ExpandKey once its key or round keys have been
// installed: those methods only read the immutable configuration and the
// installed keys. SetKey and SetRoundKeys mutate the cipher and must not run
// concurrently with those methods on the same Cipher.
//
// All errors returned by this package have messages prefixed with "rijndael: ".
package rijndael

import (
	"coursework/internal/cipher"
	"coursework/internal/gf256"
	"errors"
	"fmt"
)

const (
	// BlockSize128 is the 128-bit block size in bytes.
	BlockSize128 = 16
	// BlockSize192 is the 192-bit block size in bytes.
	BlockSize192 = 24
	// BlockSize256 is the 256-bit block size in bytes.
	BlockSize256 = 32

	// KeySize128 is the 128-bit key size in bytes.
	KeySize128 = 16
	// KeySize192 is the 192-bit key size in bytes.
	KeySize192 = 24
	// KeySize256 is the 256-bit key size in bytes.
	KeySize256 = 32
)

// AESModulus is the AES reduction polynomial x^8 + x^4 + x^3 + x + 1. It is
// used only by the standalone [NewRound] constructor, which has no modulus
// argument; ciphers created with [New] use their configured field.
const AESModulus = 0x1B

var (
	_ cipher.BlockCipher      = (*Cipher)(nil)
	_ cipher.KeyExpander      = (*Cipher)(nil)
	_ cipher.RoundTransformer = Round{}
)

// Cipher is a Rijndael block cipher with a fixed block size, key size and
// GF(2^8) reduction polynomial. Use [New] to create one.
//
// A Cipher is safe for concurrent use for encryption and decryption once a
// key has been installed; see the package documentation.
type Cipher struct {
	blockSize int
	keySize   int
	nb        int // number of four-byte columns in the state
	nk        int // number of four-byte words in the key
	nr        int // number of rounds
	field     *gf256.Field
	roundKeys [][]byte // Nr+1 keys of blockSize bytes, nil until installed
}

// New returns a Rijndael cipher for the given block size and key size in
// bytes, using the field GF(2^8) defined by modulus.
//
// blockSize and keySize must each be one of BlockSize128/BlockSize192/
// BlockSize256 and KeySize128/KeySize192/KeySize256 respectively, and modulus
// must describe an irreducible polynomial. New validates the arguments but
// does not build the S-boxes; they are computed lazily on first use.
func New(blockSize, keySize int, modulus byte) (*Cipher, error) {
	if !validBlockSize(blockSize) {
		return nil, fmt.Errorf("rijndael: block size must be %d, %d or %d bytes, got %d",
			BlockSize128, BlockSize192, BlockSize256, blockSize)
	}
	if !validKeySize(keySize) {
		return nil, fmt.Errorf("rijndael: key size must be %d, %d or %d bytes, got %d",
			KeySize128, KeySize192, KeySize256, keySize)
	}
	field, err := gf256.NewField(modulus)
	if err != nil {
		return nil, fmt.Errorf("rijndael: reduction polynomial 0x%02x: %w", modulus, err)
	}
	nb := blockSize / 4
	nk := keySize / 4
	return &Cipher{
		blockSize: blockSize,
		keySize:   keySize,
		nb:        nb,
		nk:        nk,
		nr:        max(nb, nk) + 6,
		field:     field,
	}, nil
}

// validBlockSize reports whether blockSize is one of the supported block
// sizes in bytes.
func validBlockSize(blockSize int) bool {
	switch blockSize {
	case BlockSize128, BlockSize192, BlockSize256:
		return true
	default:
		return false
	}
}

// validKeySize reports whether keySize is one of the supported key sizes in
// bytes.
func validKeySize(keySize int) bool {
	switch keySize {
	case KeySize128, KeySize192, KeySize256:
		return true
	default:
		return false
	}
}

// BlockSize returns the block size in bytes.
func (c *Cipher) BlockSize() int {
	return c.blockSize
}

// KeySize returns the key size in bytes accepted by SetKey and ExpandKey.
func (c *Cipher) KeySize() int {
	return c.keySize
}

// SetKey expands key and installs the resulting round keys. It is equivalent
// to calling ExpandKey and then SetRoundKeys.
func (c *Cipher) SetKey(key []byte) error {
	roundKeys, err := c.ExpandKey(key)
	if err != nil {
		return err
	}
	return c.SetRoundKeys(roundKeys)
}

// SetRoundKeys installs previously expanded round keys, allowing one
// expansion to be reused for many blocks or for several cipher instances.
//
// roundKeys must contain exactly Nr+1 entries of BlockSize bytes each, the
// shape produced by ExpandKey. The keys are copied, so the caller may reuse or
// modify its slice afterwards.
func (c *Cipher) SetRoundKeys(roundKeys [][]byte) error {
	if len(roundKeys) != c.nr+1 {
		return fmt.Errorf("rijndael: expected %d round keys, got %d", c.nr+1, len(roundKeys))
	}
	keys := make([][]byte, len(roundKeys))
	for i, rk := range roundKeys {
		if len(rk) != c.blockSize {
			return fmt.Errorf("rijndael: round key %d must be %d bytes, got %d",
				i, c.blockSize, len(rk))
		}
		keys[i] = append([]byte(nil), rk...)
	}
	c.roundKeys = keys
	return nil
}

// Encrypt encrypts one block. It returns a fresh slice and does not modify
// block.
func (c *Cipher) Encrypt(block []byte) ([]byte, error) {
	if len(block) != c.blockSize {
		return nil, fmt.Errorf("rijndael: expected %d-byte block, got %d", c.blockSize, len(block))
	}
	if c.roundKeys == nil {
		return nil, errors.New("rijndael: key is not set")
	}

	tables := tablesFor(c.field)
	state := make([]byte, c.blockSize)
	copy(state, block)

	addRoundKey(state, c.roundKeys[0])
	for r := 1; r < c.nr; r++ {
		applyRound(c.field, tables, c.nb, false, state, c.roundKeys[r])
	}
	applyRound(c.field, tables, c.nb, true, state, c.roundKeys[c.nr])
	return state, nil
}

// Decrypt decrypts one block. It returns a fresh slice and does not modify
// block.
func (c *Cipher) Decrypt(block []byte) ([]byte, error) {
	if len(block) != c.blockSize {
		return nil, fmt.Errorf("rijndael: expected %d-byte block, got %d", c.blockSize, len(block))
	}
	if c.roundKeys == nil {
		return nil, errors.New("rijndael: key is not set")
	}

	tables := tablesFor(c.field)
	state := make([]byte, c.blockSize)
	copy(state, block)

	// The inverse cipher applies the inverse operations in reverse order.
	addRoundKey(state, c.roundKeys[c.nr])
	for r := c.nr - 1; r >= 1; r-- {
		invShiftRows(state, c.nb)
		invSubBytes(state, &tables.invSub)
		addRoundKey(state, c.roundKeys[r])
		invMixColumns(c.field, c.nb, state)
	}
	invShiftRows(state, c.nb)
	invSubBytes(state, &tables.invSub)
	addRoundKey(state, c.roundKeys[0])
	return state, nil
}

// SBox returns a copy of the forward S-box for the cipher's configured
// field, computing and caching it on first use.
func (c *Cipher) SBox() []byte {
	tables := tablesFor(c.field)
	out := make([]byte, 256)
	copy(out, tables.sub[:])
	return out
}

// InvSBox returns a copy of the inverse S-box for the cipher's configured
// field, computing and caching it on first use.
func (c *Cipher) InvSBox() []byte {
	tables := tablesFor(c.field)
	out := make([]byte, 256)
	copy(out, tables.invSub[:])
	return out
}
