package modes

import (
	"crypto/internal/cipher"
)

// ctr implements Counter mode as a special case of Random Delta:
// delta1 = IV, delta2 = 1. The counter therefore increases as a big-endian
// integer modulo 2^(8*blockSize).
type ctr struct{}

var (
	_ Mode         = ctr{}
	_ ParallelMode = ctr{}
)

func (md ctr) transform(bc cipher.BlockCipher, iv, dst, src []byte) error {
	if _, err := check(bc, iv, dst, src); err != nil {
		return err
	}
	return keystreamXOR(bc, iv, oneDelta(bc.BlockSize()), dst, src)
}

func (md ctr) transformParallel(bc cipher.BlockCipher, iv, dst, src []byte, workers int) error {
	if _, err := check(bc, iv, dst, src); err != nil {
		return err
	}
	return keystreamXORParallel(bc, iv, oneDelta(bc.BlockSize()), dst, src, workers)
}

func (md ctr) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return md.transform(bc, iv, dst, src)
}

func (md ctr) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return md.transform(bc, iv, dst, src)
}

func (md ctr) EncryptParallel(bc cipher.BlockCipher, iv []byte, dst, src []byte, workers int) error {
	return md.transformParallel(bc, iv, dst, src, workers)
}

func (md ctr) DecryptParallel(bc cipher.BlockCipher, iv []byte, dst, src []byte, workers int) error {
	return md.transformParallel(bc, iv, dst, src, workers)
}

func (ctr) IVSize(blockSize int) int { return blockSize }
func (ctr) NeedsPadding() bool       { return false }
