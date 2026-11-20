package modes

import (
	"crypto/internal/cipher"
	"fmt"
)

type ofb struct{}

var _ Mode = ofb{}

func (md ofb) transform(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	bs, err := check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	prev_c := make([]byte, bs)
	copy(prev_c, iv)
	m := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		c, err := bc.Encrypt(prev_c)

		if err != nil {
			return fmt.Errorf("modes/ofb: block %d: %w", i/bs, err)
		}

		if len(c) != bs {
			return fmt.Errorf("modes/ofb: cipher returned %d bytes, want %d", len(c), bs)
		}

		n := len(src) - i
		if n > bs {
			n = bs
		}

		for j := 0; j < n; j++ {
			m[j] = src[i+j] ^ c[j]
		}

		copy(dst[i:i+n], m[:n])
		copy(prev_c, c)
	}
	return nil
}

func (md ofb) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return md.transform(bc, iv, dst, src)
}

func (md ofb) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return md.transform(bc, iv, dst, src)
}

func (md ofb) IVSize(blockSize int) int {
	return blockSize
}

func (e ofb) NeedsPadding() bool {
	return false
}
