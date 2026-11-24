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

	return md.process(bc, append([]byte(nil), iv...), dst, src, bs)
}

func (ofb) process(bc cipher.BlockCipher, reg, dst, src []byte, bs int) error {
	block := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		o, err := bc.Encrypt(reg)
		if err != nil {
			return fmt.Errorf("modes/ofb: block %d: %w", i/bs, err)
		}
		if len(o) != bs {
			return fmt.Errorf("modes/ofb: cipher returned %d bytes, want %d", len(o), bs)
		}

		// OFB feedback is the keystream itself, not the plaintext or ciphertext.
		copy(reg, o)

		n := len(src) - i
		if n > bs {
			n = bs
		}
		for j := 0; j < n; j++ {
			block[j] = src[i+j] ^ o[j]
		}
		copy(dst[i:i+n], block[:n])
	}
	return nil
}

func (md ofb) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return md.transform(bc, iv, dst, src)
}

func (md ofb) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return md.transform(bc, iv, dst, src)
}

func (ofb) IVSize(blockSize int) int { return blockSize }
func (ofb) NeedsPadding() bool       { return false }
