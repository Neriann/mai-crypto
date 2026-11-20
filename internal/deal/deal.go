package deal

import (
	"crypto/internal/cipher"
	"crypto/internal/feistel"
	"fmt"
)

var _ cipher.BlockCipher = (*Cipher)(nil)

// Cipher implements DEAL. Its Feistel network has a 128-bit block; the round
// function is DES with a 64-bit round key.
type Cipher struct {
	net *feistel.Network
}

func NewCipher(exp cipher.KeyExpander, f cipher.RoundTransformer) *Cipher {
	return &Cipher{net: feistel.NewNetwork(BlockSize, exp, f)}
}

// New returns a DEAL cipher with the standard key schedule and the DES round
// adapter.
func New() *Cipher {
	return NewCipher(KeyExpander{}, NewDESRound())
}

func (c *Cipher) BlockSize() int {
	return BlockSize
}

func (c *Cipher) SetKey(key []byte) error {
	return c.net.SetKey(key)
}

func (c *Cipher) Encrypt(block []byte) ([]byte, error) {
	if len(block) != BlockSize {
		return nil, fmt.Errorf("deal: expected %d-byte block, got %d", BlockSize, len(block))
	}

	// DEAL computes X_j^L = E(X_{j-1}^L) XOR X_{j-1}^R and
	// X_j^R = X_{j-1}^L. The standard Feistel network in package feistel
	// operates on (R, L), so the input halves are swapped first.
	return c.net.Process(swapHalves(block), false)
}

func (c *Cipher) Decrypt(block []byte) ([]byte, error) {
	if len(block) != BlockSize {
		return nil, fmt.Errorf("deal: expected %d-byte block, got %d", BlockSize, len(block))
	}

	out, err := c.net.Process(block, true)
	if err != nil {
		return nil, err
	}
	return swapHalves(out), nil
}

func swapHalves(block []byte) []byte {
	half := len(block) / 2
	out := make([]byte, len(block))
	copy(out, block[half:])
	copy(out[half:], block[:half])
	return out
}
