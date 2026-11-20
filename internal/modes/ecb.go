package modes

import (
	"crypto/internal/cipher"
	"fmt"
)

type ecb struct{}

var _ Mode = ecb{}

func (md ecb) transform(bc cipher.BlockCipher, iv []byte, dst, src []byte, turn func([]byte) ([]byte, error)) error {
	bs := bc.BlockSize()

	if len(src)%bs != 0 {
		return fmt.Errorf("modes/ecb: source length %d is not a multiple of block size %d", len(src), bs)
	}
	if len(dst) != len(src) {
		return fmt.Errorf("modes/ecb: destination length %d, want %d", len(dst), len(src))
	}

	for i := 0; i < len(src); i += bs {
		out, err := turn(src[i : i+bs])

		if err != nil {
			return fmt.Errorf("modes/ecb: block %d: %w", i/bs, err)
		}

		if len(out) != bs {
			return fmt.Errorf("modes/ecb: cipher returned %d bytes, want %d", len(out), bs)
		}
		copy(dst[i:i+bs], out)
	}
	return nil
}

func (md ecb) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return md.transform(bc, iv, dst, src, bc.Encrypt)
}

func (md ecb) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return md.transform(bc, iv, dst, src, bc.Decrypt)
}

func (ecb) IVSize(blockSize int) int {
	return 0
}

func (ecb) NeedsPadding() bool {
	return true
}
