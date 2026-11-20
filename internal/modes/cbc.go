package modes

import (
	"crypto/internal/cipher"
	"fmt"
)

type cbc struct{}

var _ Mode = cbc{}

func (md cbc) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	bs, err := check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	prev_c := make([]byte, bs)
	copy(prev_c, iv)
	m := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		for j := 0; j < bs; j++ {
			m[j] = src[i+j] ^ prev_c[j]
		}
		c, err := bc.Encrypt(m)

		if err != nil {
			return fmt.Errorf("modes/cbc: block %d: %w", i/bs, err)
		}

		if len(c) != bs {
			return fmt.Errorf("modes/cbc: cipher returned %d bytes, want %d", len(c), bs)
		}
		copy(dst[i:i+bs], c)
		copy(prev_c, c)
	}
	return nil
}

func (md cbc) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	bs, err := check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	prev_c := make([]byte, len(iv))
	copy(prev_c, iv)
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
			m[j] ^= prev_c[j]
		}

		copy(dst[i:i+bs], m)
		copy(prev_c, c)
	}
	return nil
}

func (md cbc) IVSize(blockSize int) int {
	return blockSize
}

func (md cbc) NeedsPadding() bool {
	return true
}
