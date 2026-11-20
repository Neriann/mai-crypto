package modes

import (
	"crypto/internal/cipher"
	"fmt"
)

type pcbc struct{}

var _ Mode = pcbc{}

func (pcbc) check(bc cipher.BlockCipher, iv, dst, src []byte) (int, error) {
	bs, err := check(bc, iv, dst, src)
	if err != nil {
		return 0, err
	}
	if len(src)%bs != 0 {
		return 0, fmt.Errorf("modes/pcbc: source length %d is not a multiple of block size %d", len(src), bs)
	}
	return bs, nil
}

func (md pcbc) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	bs, err := md.check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	prev := make([]byte, bs)
	copy(prev, iv)
	block := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		for j := 0; j < bs; j++ {
			block[j] = src[i+j] ^ prev[j]
		}
		c, err := bc.Encrypt(block)
		if err != nil {
			return fmt.Errorf("modes/pcbc: block %d: %w", i/bs, err)
		}
		if len(c) != bs {
			return fmt.Errorf("modes/pcbc: cipher returned %d bytes, want %d", len(c), bs)
		}
		// Update the chain before writing to dst: dst may alias src, and
		// the PCBC feed-forward needs the original plaintext block.
		for j := 0; j < bs; j++ {
			prev[j] = c[j] ^ src[i+j]
		}
		copy(dst[i:i+bs], c)
	}
	return nil
}

func (md pcbc) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	bs, err := md.check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	prev := make([]byte, bs)
	copy(prev, iv)
	cur := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		copy(cur, src[i:i+bs])
		pt, err := bc.Decrypt(cur)
		if err != nil {
			return fmt.Errorf("modes/pcbc: block %d: %w", i/bs, err)
		}
		if len(pt) != bs {
			return fmt.Errorf("modes/pcbc: cipher returned %d bytes, want %d", len(pt), bs)
		}
		for j := 0; j < bs; j++ {
			pt[j] ^= prev[j]
		}
		copy(dst[i:i+bs], pt)
		for j := 0; j < bs; j++ {
			prev[j] = pt[j] ^ cur[j]
		}
	}
	return nil
}

func (pcbc) IVSize(blockSize int) int { return blockSize }
func (pcbc) NeedsPadding() bool       { return true }
