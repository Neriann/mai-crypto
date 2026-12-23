// Package sha256 implements SHA-256 as specified in FIPS 180-4.
package sha256

import (
	"encoding/binary"
	"math/bits"
)

// Size is the size of a SHA-256 digest in bytes.
const Size = 32

// BlockSize is the SHA-256 block size in bytes.
const BlockSize = 64

// Digest holds an incremental SHA-256 computation. Use New or Reset before use.
// A Digest must not be used concurrently.
type Digest struct {
	h      [8]uint32
	buf    [BlockSize]byte
	used   int
	length uint64
}

// New returns an initialized SHA-256 digest.
func New() *Digest {
	d := new(Digest)
	d.Reset()
	return d
}

// Reset discards the current message and restores the initial state.
func (d *Digest) Reset() {
	*d = Digest{h: [8]uint32{0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19}}
}

// Size returns the digest size in bytes.
func (d *Digest) Size() int { return Size }

// BlockSize returns the block size in bytes.
func (d *Digest) BlockSize() int { return BlockSize }

// Write appends p to the message. It always returns len(p), nil.
func (d *Digest) Write(p []byte) (int, error) {
	n := len(p)
	d.length += uint64(n)
	if d.used > 0 {
		copied := copy(d.buf[d.used:], p)
		d.used += copied
		p = p[copied:]
		if d.used == BlockSize {
			d.block(d.buf[:])
			d.used = 0
		}
	}
	for len(p) >= BlockSize {
		d.block(p[:BlockSize])
		p = p[BlockSize:]
	}
	if len(p) > 0 {
		d.used = copy(d.buf[:], p)
	}
	return n, nil
}

// Sum appends the current digest to b without modifying the computation state.
func (d *Digest) Sum(b []byte) []byte {
	copyDigest := *d
	sum := copyDigest.finish()
	return append(b, sum[:]...)
}

// Sum returns the SHA-256 digest of data.
func Sum(data []byte) [Size]byte {
	d := New()
	d.Write(data)
	return d.finish()
}

func (d *Digest) finish() [Size]byte {
	bitLength := d.length << 3
	var padding [2 * BlockSize]byte
	padding[0] = 0x80
	n := 56 - d.used
	if n <= 0 {
		n += BlockSize
	}
	binary.BigEndian.PutUint64(padding[n:n+8], bitLength)
	d.Write(padding[:n+8])
	var out [Size]byte
	for i, word := range d.h {
		binary.BigEndian.PutUint32(out[i*4:], word)
	}
	return out
}

var roundConstants = [64]uint32{
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
	0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
	0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
	0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
	0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
	0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
	0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
	0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
	0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
}

func (d *Digest) block(p []byte) {
	var w [64]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(p[i*4:])
	}
	for i := 16; i < 64; i++ {
		x, y := w[i-15], w[i-2]
		s0 := bits.RotateLeft32(x, -7) ^ bits.RotateLeft32(x, -18) ^ (x >> 3)
		s1 := bits.RotateLeft32(y, -17) ^ bits.RotateLeft32(y, -19) ^ (y >> 10)
		w[i] = w[i-16] + s0 + w[i-7] + s1
	}
	a, b, c, e0 := d.h[0], d.h[1], d.h[2], d.h[3]
	e, f, g, h := d.h[4], d.h[5], d.h[6], d.h[7]
	for i := 0; i < 64; i++ {
		s1 := bits.RotateLeft32(e, -6) ^ bits.RotateLeft32(e, -11) ^ bits.RotateLeft32(e, -25)
		ch := (e & f) ^ (^e & g)
		t1 := h + s1 + ch + roundConstants[i] + w[i]
		s0 := bits.RotateLeft32(a, -2) ^ bits.RotateLeft32(a, -13) ^ bits.RotateLeft32(a, -22)
		maj := (a & b) ^ (a & c) ^ (b & c)
		t2 := s0 + maj
		h, g, f, e, e0, c, b, a = g, f, e, e0+t1, c, b, a, t1+t2
	}
	d.h[0] += a
	d.h[1] += b
	d.h[2] += c
	d.h[3] += e0
	d.h[4] += e
	d.h[5] += f
	d.h[6] += g
	d.h[7] += h
}
