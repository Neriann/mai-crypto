package modes

import (
	"crypto/internal/cipher"
	"fmt"
	"runtime"
	"sync"
)

type ctr struct{}

var (
	_ Mode         = ctr{}
	_ ParallelMode = ctr{}
)

// addCounter adds n to the big-endian counter block, modulo 2^(8*len(block)).
func addCounter(block []byte, n uint64) {
	for j := len(block) - 1; j >= 0 && n > 0; j-- {
		sum := uint64(block[j]) + (n & 0xff)
		block[j] = byte(sum)
		n = (n >> 8) + (sum >> 8)
	}
}

func (md ctr) transform(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	bs, err := check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	counter := make([]byte, bs)
	gamma := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		copy(counter, iv)
		addCounter(counter, uint64(i/bs))

		g, err := bc.Encrypt(counter)
		if err != nil {
			return fmt.Errorf("modes/ctr: block %d: %w", i/bs, err)
		}
		if len(g) != bs {
			return fmt.Errorf("modes/ctr: cipher returned %d bytes, want %d", len(g), bs)
		}
		copy(gamma, g)

		n := len(src) - i
		if n > bs {
			n = bs
		}
		for j := 0; j < n; j++ {
			dst[i+j] = src[i+j] ^ gamma[j]
		}
	}
	return nil
}

func (md ctr) transformParallel(bc cipher.BlockCipher, iv []byte, dst, src []byte, workers int) error {
	bs, err := check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	blocks := (len(src) + bs - 1) / bs
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if workers > blocks {
		workers = blocks
	}
	if workers <= 1 {
		return md.transform(bc, iv, dst, src)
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

			counter := make([]byte, bs)
			gamma := make([]byte, bs)

			for b := start; b < end; b++ {
				copy(counter, iv)
				addCounter(counter, uint64(b))

				g, err := bc.Encrypt(counter)
				if err != nil {
					errs <- fmt.Errorf("modes/ctr: block %d: %w", b, err)
					return
				}
				if len(g) != bs {
					errs <- fmt.Errorf("modes/ctr: cipher returned %d bytes, want %d", len(g), bs)
					return
				}
				copy(gamma, g)

				i := b * bs
				n := len(src) - i
				if n > bs {
					n = bs
				}
				for j := 0; j < n; j++ {
					dst[i+j] = src[i+j] ^ gamma[j]
				}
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
