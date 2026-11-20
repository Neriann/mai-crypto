package modes

import (
	"crypto/internal/cipher"
	"fmt"
)

// rd implements the Random Delta mode. The keystream is
//
//	gamma_i = E(delta_i),  C_i = P_i XOR gamma_i,
//	delta_{i+1} = delta_i + delta2 (mod 2^(8*blockSize)).
//
// Both deltas must be supplied through the variadic "extra" arguments of
// NewMode / NewCipherContext as two []byte values of block size. The initial
// value delta1 is not an IV in the usual sense, therefore IVSize is zero.
type rd struct {
	delta1 []byte
	delta2 []byte
}

var _ Mode = rd{}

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

func (r rd) transform(bc cipher.BlockCipher, iv, dst, src []byte) error {
	bs, err := r.check(bc, iv, dst, src)
	if err != nil {
		return err
	}

	delta := make([]byte, bs)
	copy(delta, r.delta1)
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

		addDelta(delta, r.delta2)
	}
	return nil
}

func (r rd) Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return r.transform(bc, iv, dst, src)
}

func (r rd) Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error {
	return r.transform(bc, iv, dst, src)
}

func (rd) IVSize(blockSize int) int { return 0 }
func (rd) NeedsPadding() bool       { return false }
