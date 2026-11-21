package modes

import (
	"crypto/internal/cipher"
	"fmt"
	"runtime"
	"sync"
)

type cfb struct{}

var (
	_ Mode         = cfb{}
	_ ParallelMode = cfb{}
)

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

// EncryptParallel falls back to the sequential implementation: CFB
// encryption feeds ciphertext back into the next block.
func (md cfb) EncryptParallel(bc cipher.BlockCipher, iv []byte, dst, src []byte, workers int) error {
	return md.Encrypt(bc, iv, dst, src)
}

// DecryptParallel decrypts independent CFB blocks concurrently. For
// decryption the feedback is the ciphertext, which is fully known, so
// P_i = C_i XOR E(C_{i-1}) can be computed in any order.
func (md cfb) DecryptParallel(bc cipher.BlockCipher, iv []byte, dst, src []byte, workers int) error {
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
		return md.Decrypt(bc, iv, dst, src)
	}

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

			reg := make([]byte, bs)

			for b := start; b < end; b++ {
				var prev []byte
				if b == 0 {
					prev = iv
				} else {
					prev = in[(b-1)*bs : b*bs]
				}
				copy(reg, prev)

				o, err := bc.Encrypt(reg)
				if err != nil {
					errs <- fmt.Errorf("modes/cfb: block %d: %w", b, err)
					return
				}
				if len(o) != bs {
					errs <- fmt.Errorf("modes/cfb: cipher returned %d bytes, want %d", len(o), bs)
					return
				}

				i := b * bs
				n := len(src) - i
				if n > bs {
					n = bs
				}
				for j := 0; j < n; j++ {
					dst[i+j] = in[i+j] ^ o[j]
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

func (cfb) IVSize(blockSize int) int { return blockSize }
func (cfb) NeedsPadding() bool       { return false }
