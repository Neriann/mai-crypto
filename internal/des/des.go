package des

import (
	"crypto/internal/bitperm"
	"crypto/internal/cipher"
	"crypto/internal/feistel"
	"crypto/internal/prerequisites"
	"fmt"
)

const (
	BlockSize  = 8 // 64 bit
	KeySize    = 8 // 64(56) bit
	RoundCount = 16
)

var _ cipher.BlockCipher = (*Cipher)(nil)

type Cipher struct {
	net *feistel.Network
}

func NewCipher(exp cipher.KeyExpander, f cipher.RoundTransformer) *Cipher {
	return &Cipher{net: feistel.NewNetwork(BlockSize, exp, f)}
}

// New returns a DES cipher with the standard key schedule and round function.
func New() *Cipher {
	return NewCipher(KeyExpander{}, desRoundTransformer{})
}

// NewRoundTransformer returns the standard DES round function as a separate
// implementation of cipher.RoundTransformer.
func NewRoundTransformer() cipher.RoundTransformer {
	return desRoundTransformer{}
}

func (c *Cipher) transform(block []byte, isDecrypt bool) ([]byte, error) {
	if len(block) != BlockSize {
		return nil, fmt.Errorf("des: expected %d-byte block, got %d", BlockSize, len(block))
	}

	ip, err := bitperm.Permute(block, prerequisites.IP[:], bitperm.MSBFirst, bitperm.OneBased)

	if err != nil {
		return nil, err
	}

	out, err := c.net.Process(ip, isDecrypt)
	if err != nil {
		return nil, err
	}
	return bitperm.Permute(out, prerequisites.FP[:], bitperm.MSBFirst, bitperm.OneBased)
}

func (c *Cipher) BlockSize() int {
	return BlockSize
}

func (c *Cipher) Encrypt(block []byte) ([]byte, error) {
	return c.transform(block, false)
}

func (c *Cipher) Decrypt(block []byte) ([]byte, error) {
	return c.transform(block, true)
}

func (c *Cipher) SetKey(key []byte) error {
	if len(key) != KeySize {
		return fmt.Errorf("des: key must be %d bytes, got %d", KeySize, len(key))
	}
	return c.net.SetKey(key)
}
