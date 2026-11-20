package modes

import (
	"crypto/internal/cipher"
	"fmt"
)

type pcbc struct{}

var _ Mode = pcbc{}

func (md pcbc) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	bs, err := check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	prev := make([]byte, bs)
	copy(prev, iv)
	m := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		for j := 0; j < bs; j++ {
			m[j] = src[i+j] ^ prev[j]
		}
		c, err := bc.Encrypt(m)

		if err != nil {
			return fmt.Errorf("modes/cbc: block %d: %w", i/bs, err)
		}

		if len(c) != bs {
			return fmt.Errorf("modes/cbc: cipher returned %d bytes, want %d", len(c), bs)
		}
		copy(dst[i:i+bs], c)

		for j := 0; j < bs; j++ {
			prev[j] ^= c[j] ^ src[i+j]
		}
	}
	return nil
}

func (md pcbc) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	bs, err := check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	prev := make([]byte, len(iv))
	copy(prev, iv)
	c := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		copy(c, src[i:i+bs])

		m, err := bc.Decrypt(c)

		if err != nil {
			return fmt.Errorf("modes/cbc: block %d: %w", i/bs, err)
		}

		if len(m) != bs {
			return fmt.Errorf("modes/cbc: cipher returned %d bytes, want %d", len(m), bs)
		}

		for j := 0; j < bs; j++ {
			m[j] ^= prev[j]
		}

		copy(dst[i:i+bs], m)

		for j := 0; j < bs; j++ {
			prev[j] = m[j] ^ c[j]
		}
	}
	return nil
}

func (md pcbc) IVSize(blockSize int) int {
	return blockSize
}

func (md pcbc) NeedsPadding() bool {
	return true
}
