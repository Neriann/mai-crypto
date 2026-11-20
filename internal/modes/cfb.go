package modes

import (
	"crypto/internal/cipher"
	"fmt"
)

type cfb struct{}

var _ Mode = cfb{}

func (md cfb) transform(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	// TODO: rewrite
	bs, err := check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	prev_c := make([]byte, bs)
	copy(prev_c, iv)
	m := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		c, err := bc.Encrypt(prev_c)

		for j := 0; j < bs; j++ {
			m[j] = src[i+j] ^ c[j]
		}

		if err != nil {
			return fmt.Errorf("modes/cfb: block %d: %w", i/bs, err)
		}

		if len(c) != bs {
			return fmt.Errorf("modes/cfb: cipher returned %d bytes, want %d", len(c), bs)
		}
		copy(dst[i:i+bs], m)
		copy(prev_c, c)
	}
	return nil
}

func (md cfb) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {

}

func (md cfb) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	bs, err := check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	prev_c := make([]byte, len(iv))
	copy(prev_c, iv)
	m := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		c, err := bc.Encrypt(prev_c)

		for j := 0; j < bs; j++ {
			m[j] = src[i+j] ^ c[j]
		}

		if err != nil {
			return fmt.Errorf("modes/cfb: block %d: %w", i/bs, err)
		}

		if len(c) != bs {
			return fmt.Errorf("modes/cfb: cipher returned %d bytes, want %d", len(c), bs)
		}
		copy(dst[i:i+bs], m)
		copy(prev_c, c)
	}
	return nil
}

func (md cfb) IVSize(blockSize int) int {
	return blockSize
}

func (e cfb) NeedsPadding() bool {
	return false
}