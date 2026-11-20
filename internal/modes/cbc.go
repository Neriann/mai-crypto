package modes

import (
	"crypto/internal/cipher"
	"fmt"
)

type cbc struct{}

var _ Mode = cbc{}

func (cbc) check(bc cipher.BlockCipher, iv, dst, src []byte) (int, error) {
	bs, err := check(bc, iv, dst, src)
	if err != nil {
		return 0, err
	}
	if len(src)%bs != 0 {
		return 0, fmt.Errorf("modes/cbc: source length %d is not a multiple of block size %d", len(src), bs)
	}
	return bs, nil
}

func (md cbc) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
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
		ct, err := bc.Encrypt(block)
		if err != nil {
			return fmt.Errorf("modes/cbc: block %d: %w", i/bs, err)
		}
		if len(ct) != bs {
			return fmt.Errorf("modes/cbc: cipher returned %d bytes, want %d", len(ct), bs)
		}
		copy(dst[i:i+bs], ct)
		copy(prev, ct)
	}
	return nil
}

func (md cbc) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	bs, err := md.check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	prev := make([]byte, bs)
	copy(prev, iv)
	cur := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		copy(cur, src[i:i+bs]) // protect against dst aliasing src
		pt, err := bc.Decrypt(cur)
		if err != nil {
			return fmt.Errorf("modes/cbc: block %d: %w", i/bs, err)
		}
		if len(pt) != bs {
			return fmt.Errorf("modes/cbc: cipher returned %d bytes, want %d", len(pt), bs)
		}
		for j := 0; j < bs; j++ {
			pt[j] ^= prev[j]
		}
		copy(dst[i:i+bs], pt)
		copy(prev, cur)
	}
	return nil
}

func (cbc) IVSize(blockSize int) int { return blockSize }
func (cbc) NeedsPadding() bool       { return true }
