package modes

import (
	"crypto/internal/cipher"
	"fmt"
	"runtime"
	"sync"
)

type ecb struct{}

var (
	_ Mode         = ecb{}
	_ ParallelMode = ecb{}
)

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

func (md ecb) transformParallel(bc cipher.BlockCipher, iv []byte, dst, src []byte, workers int, turn func([]byte) ([]byte, error)) error {
	bs := bc.BlockSize()

	if len(src)%bs != 0 {
		return fmt.Errorf("modes/ecb: source length %d is not a multiple of block size %d", len(src), bs)
	}
	if len(dst) != len(src) {
		return fmt.Errorf("modes/ecb: destination length %d, want %d", len(dst), len(src))
	}

	blocks := len(src) / bs
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if workers > blocks {
		workers = blocks
	}
	if workers <= 1 {
		return md.transform(bc, iv, dst, src, turn)
	}

	chunk := (blocks + workers - 1) / workers
	errs := make(chan error, workers)

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		start := w * chunk
		end := start + chunk
		if end > blocks {
			end = blocks
		}
		if start >= end {
			break
		}

		wg.Add(1)
		go func(start, end int) {
			defer wg.Done()
			for i := start * bs; i < end*bs; i += bs {
				out, err := turn(src[i : i+bs])
				if err != nil {
					errs <- fmt.Errorf("modes/ecb: block %d: %w", i/bs, err)
					return
				}
				if len(out) != bs {
					errs <- fmt.Errorf("modes/ecb: cipher returned %d bytes, want %d", len(out), bs)
					return
				}
				copy(dst[i:i+bs], out)
			}
		}(start, end)
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func (md ecb) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return md.transform(bc, iv, dst, src, bc.Encrypt)
}

func (md ecb) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return md.transform(bc, iv, dst, src, bc.Decrypt)
}

func (md ecb) EncryptParallel(bc cipher.BlockCipher, iv []byte, dst, src []byte, workers int) error {
	return md.transformParallel(bc, iv, dst, src, workers, bc.Encrypt)
}

func (md ecb) DecryptParallel(bc cipher.BlockCipher, iv []byte, dst, src []byte, workers int) error {
	return md.transformParallel(bc, iv, dst, src, workers, bc.Decrypt)
}

func (ecb) IVSize(blockSize int) int {
	return 0
}

func (ecb) NeedsPadding() bool {
	return true
}
