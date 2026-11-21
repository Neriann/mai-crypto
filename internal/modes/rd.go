package modes

import (
	"crypto/internal/cipher"
	"fmt"
	"math/big"
	"runtime"
	"sync"
)

// rd implements the Random Delta mode. The keystream is
//
//	gamma_i = E(delta_i),  C_i = P_i XOR gamma_i,
//	delta_{i+1} = delta_i + delta2 (mod 2^(8*blockSize)).
//
// Both deltas must be supplied through the variadic "extra" arguments of
// NewMode / NewCipherContext as two []byte values of block size. The initial
// value delta1 is not an IV in the usual sense, therefore IVSize is zero.
//
// Counter mode is the special case delta2 = 1 (see ctr.go). The shared
// keystream helpers below are used by both modes.
type rd struct {
	delta1 []byte
	delta2 []byte
}

var (
	_ Mode         = rd{}
	_ ParallelMode = rd{}
)

func newRandomDelta(extra ...any) (Mode, error) {
	var deltas [][]byte
	for _, v := range extra {
		if b, ok := v.([]byte); ok {
			deltas = append(deltas, append([]byte(nil), b...))
		}
	}
	if len(deltas) != 2 {
		return nil, fmt.Errorf("modes/rd: want two []byte deltas in extra, got %d", len(deltas))
	}
	return rd{delta1: deltas[0], delta2: deltas[1]}, nil
}

func (r rd) check(bc cipher.BlockCipher, iv, dst, src []byte) (int, error) {
	bs := bc.BlockSize()
	if len(iv) != 0 {
		return 0, fmt.Errorf("modes/rd: iv length %d, want 0", len(iv))
	}
	if len(r.delta1) != bs {
		return 0, fmt.Errorf("modes/rd: delta1 length %d, want %d", len(r.delta1), bs)
	}
	if len(r.delta2) != bs {
		return 0, fmt.Errorf("modes/rd: delta2 length %d, want %d", len(r.delta2), bs)
	}
	if len(dst) != len(src) {
		return 0, fmt.Errorf("modes/rd: destination length %d, want %d", len(dst), len(src))
	}
	return bs, nil
}

// addDelta adds add to dst as big-endian integers, modulo 2^(8*len(dst)).
func addDelta(dst, add []byte) {
	carry := 0
	for i := len(dst) - 1; i >= 0; i-- {
		sum := int(dst[i]) + int(add[i]) + carry
		dst[i] = byte(sum)
		carry = sum >> 8
	}
}

// oneDelta returns the big-endian representation of 1 in blockSize bytes.
func oneDelta(blockSize int) []byte {
	d := make([]byte, blockSize)
	d[blockSize-1] = 1
	return d
}

// deltaAt returns delta1 + index*delta2 modulo 2^(8*len(delta1)). It is used
// to give each parallel worker its own starting state.
func deltaAt(delta1, delta2 []byte, index uint64) []byte {
	out := make([]byte, len(delta1))
	if index == 0 {
		copy(out, delta1)
		return out
	}

	mod := new(big.Int).Lsh(big.NewInt(1), uint(8*len(delta1)))
	a := new(big.Int).SetBytes(delta1)
	b := new(big.Int).SetBytes(delta2)
	b.Mul(b, new(big.Int).SetUint64(index))
	a.Add(a, b)
	a.Mod(a, mod)
	a.FillBytes(out)
	return out
}

// keystreamXOR applies the Random Delta keystream to src. It is the common
// implementation of Random Delta and Counter (delta2 = 1).
func keystreamXOR(bc cipher.BlockCipher, delta1, delta2, dst, src []byte) error {
	bs := bc.BlockSize()
	if len(delta1) != bs {
		return fmt.Errorf("modes/rd: delta1 length %d, want %d", len(delta1), bs)
	}
	if len(delta2) != bs {
		return fmt.Errorf("modes/rd: delta2 length %d, want %d", len(delta2), bs)
	}
	if len(dst) != len(src) {
		return fmt.Errorf("modes/rd: destination length %d, want %d", len(dst), len(src))
	}

	delta := append([]byte(nil), delta1...)
	gamma := make([]byte, bs)

	for i := 0; i < len(src); i += bs {
		g, err := bc.Encrypt(delta)
		if err != nil {
			return fmt.Errorf("modes/rd: block %d: %w", i/bs, err)
		}
		if len(g) != bs {
			return fmt.Errorf("modes/rd: cipher returned %d bytes, want %d", len(g), bs)
		}
		copy(gamma, g)

		n := len(src) - i
		if n > bs {
			n = bs
		}
		for j := 0; j < n; j++ {
			dst[i+j] = src[i+j] ^ gamma[j]
		}

		addDelta(delta, delta2)
	}
	return nil
}

// keystreamXORParallel is the parallel version of keystreamXOR. Since the
// delta for block i is delta1 + i*delta2, every block can be processed
// independently once the starting delta of its chunk is known.
func keystreamXORParallel(bc cipher.BlockCipher, delta1, delta2, dst, src []byte, workers int) error {
	bs := bc.BlockSize()
	if len(delta1) != bs {
		return fmt.Errorf("modes/rd: delta1 length %d, want %d", len(delta1), bs)
	}
	if len(delta2) != bs {
		return fmt.Errorf("modes/rd: delta2 length %d, want %d", len(delta2), bs)
	}
	if len(dst) != len(src) {
		return fmt.Errorf("modes/rd: destination length %d, want %d", len(dst), len(src))
	}

	blocks := (len(src) + bs - 1) / bs
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if workers > blocks {
		workers = blocks
	}
	if workers <= 1 {
		return keystreamXOR(bc, delta1, delta2, dst, src)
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

			delta := deltaAt(delta1, delta2, uint64(start))
			gamma := make([]byte, bs)

			for b := start; b < end; b++ {
				g, err := bc.Encrypt(delta)
				if err != nil {
					errs <- fmt.Errorf("modes/rd: block %d: %w", b, err)
					return
				}
				if len(g) != bs {
					errs <- fmt.Errorf("modes/rd: cipher returned %d bytes, want %d", len(g), bs)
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

				addDelta(delta, delta2)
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

func (r rd) transform(bc cipher.BlockCipher, iv, dst, src []byte) error {
	if _, err := r.check(bc, iv, dst, src); err != nil {
		return err
	}
	return keystreamXOR(bc, r.delta1, r.delta2, dst, src)
}

func (r rd) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return r.transform(bc, iv, dst, src)
}

func (r rd) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return r.transform(bc, iv, dst, src)
}

func (r rd) EncryptParallel(bc cipher.BlockCipher, iv []byte, dst, src []byte, workers int) error {
	if _, err := r.check(bc, iv, dst, src); err != nil {
		return err
	}
	return keystreamXORParallel(bc, r.delta1, r.delta2, dst, src, workers)
}

func (r rd) DecryptParallel(bc cipher.BlockCipher, iv []byte, dst, src []byte, workers int) error {
	return r.EncryptParallel(bc, iv, dst, src, workers)
}

func (rd) IVSize(blockSize int) int { return 0 }
func (rd) NeedsPadding() bool       { return false }
