package modes

import (
	"crypto/internal/cipher"
	"fmt"
)

type cfb struct{}

var _ Mode = cfb{}

func (md cfb) process(bc cipher.BlockCipher, iv []byte, dst, src []byte, encrypt bool) error {
	bs, err := check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	reg := make([]byte, bs)
	copy(reg, iv)

	cur := make([]byte, bs) // C_i: computed while encrypting, read from src while decrypting
	out := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		o, err := bc.Encrypt(reg)
		if err != nil {
			return fmt.Errorf("modes/cfb: block %d: %w", i/bs, err)
		}
		if len(o) != bs {
			return fmt.Errorf("modes/cfb: cipher returned %d bytes, want %d", len(o), bs)
		}

		n := len(src) - i
		if n > bs {
			n = bs
		}

		copy(cur[:n], src[i:i+n]) // also protects against dst aliasing src
		for j := 0; j < n; j++ {
			out[j] = cur[j] ^ o[j]
		}
		copy(dst[i:i+n], out[:n])

		if n == bs {
			if encrypt {
				copy(reg, out[:bs]) // CFB feedback is the ciphertext
			} else {
				copy(reg, cur[:bs])
			}
		}
	}
	return nil
}

func (md cfb) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return md.process(bc, iv, dst, src, true)
}

func (md cfb) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return md.process(bc, iv, dst, src, false)
}

func (cfb) IVSize(blockSize int) int { return blockSize }
func (cfb) NeedsPadding() bool       { return false }
