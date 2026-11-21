package modes

import (
	"crypto/internal/cipher"
	"fmt"
	"runtime"
	"sync"
)

type cbc struct{}

var (
	_ Mode         = cbc{}
	_ ParallelMode = cbc{}
)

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

// EncryptParallel falls back to the sequential implementation: CBC encryption
// is inherently serial because each ciphertext block depends on the previous
// one.
func (md cbc) EncryptParallel(bc cipher.BlockCipher, iv []byte, dst, src []byte, workers int) error {
	return md.Encrypt(bc, iv, dst, src)
}

// DecryptParallel decrypts independent CBC blocks concurrently. P_i depends
// only on C_i and C_{i-1}, so every block can be processed on its own.
func (md cbc) DecryptParallel(bc cipher.BlockCipher, iv []byte, dst, src []byte, workers int) error {
	bs, err := md.check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	blocks := len(src) / bs
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if workers > blocks {
		workers = blocks
	}
	if workers <= 1 {
		return md.Decrypt(bc, iv, dst, src)
	}

	// In-place decryption needs the original ciphertext of the previous
	// block, so keep a private copy when dst and src share their storage.
	in := src
	if len(src) > 0 && &dst[0] == &src[0] {
		in = append([]byte(nil), src...)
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

			cur := make([]byte, bs)
			out := make([]byte, bs)

			for b := start; b < end; b++ {
				i := b * bs
				copy(cur, in[i:i+bs])

				pt, err := bc.Decrypt(cur)
				if err != nil {
					errs <- fmt.Errorf("modes/cbc: block %d: %w", b, err)
					return
				}
				if len(pt) != bs {
					errs <- fmt.Errorf("modes/cbc: cipher returned %d bytes, want %d", len(pt), bs)
					return
				}

				var prev []byte
				if b == 0 {
					prev = iv
				} else {
					prev = in[i-bs : i]
				}
				for j := 0; j < bs; j++ {
					out[j] = pt[j] ^ prev[j]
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

func (cbc) IVSize(blockSize int) int { return blockSize }
func (cbc) NeedsPadding() bool       { return true }
