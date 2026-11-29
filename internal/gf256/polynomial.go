package gf256

import (
	"math/bits"
	"strconv"
	"strings"
)

// ModulusPolynomial returns the polynomial x^8 + bits(m) as a [Polynomial].
// The modulus byte m supplies the eight low coefficients while the
// coefficient of x^8 is implicit and always one.
func ModulusPolynomial(m byte) Polynomial { return Polynomial{m, 0x01} }

// Format renders p with descending powers of x, for example
// "x^8 + x^4 + x^3 + x + 1". Zero coefficients are omitted, "x" is used
// instead of "x^1", and the zero polynomial is rendered as "0".
func (Service) Format(p Polynomial) string {
	p = normalize(p)
	deg := degreeOf(p)
	if deg < 0 {
		return "0"
	}
	var b strings.Builder
	for i := deg; i >= 0; i-- {
		if coeff(p, i) == 0 {
			continue
		}
		if b.Len() > 0 {
			b.WriteString(" + ")
		}
		switch i {
		case 0:
			b.WriteByte('1')
		case 1:
			b.WriteByte('x')
		default:
			b.WriteByte('x')
			b.WriteByte('^')
			b.WriteString(strconv.Itoa(i))
		}
	}
	return b.String()
}

// normalize returns p with trailing zero bytes removed. The returned slice
// aliases p and must not be modified through it.
func normalize(p Polynomial) Polynomial {
	n := len(p)
	for n > 0 && p[n-1] == 0 {
		n--
	}
	return p[:n]
}

// clonePoly returns an independent copy of p with trailing zero bytes
// removed; the zero polynomial is returned as nil.
func clonePoly(p Polynomial) Polynomial {
	p = normalize(p)
	if len(p) == 0 {
		return nil
	}
	return append(Polynomial(nil), p...)
}

// degreeOf returns the degree of p, that is the index of its highest set
// bit, or -1 for the zero polynomial.
func degreeOf(p Polynomial) int {
	n := len(p)
	for n > 0 && p[n-1] == 0 {
		n--
	}
	if n == 0 {
		return -1
	}
	return 8*(n-1) + bits.Len8(p[n-1]) - 1
}

// coeff returns the coefficient of x^i in p, which is always 0 or 1.
func coeff(p Polynomial, i int) int {
	if i < 0 {
		return 0
	}
	b := i / 8
	if b >= len(p) {
		return 0
	}
	return int(p[b] >> uint(i%8) & 1)
}

// equalPoly reports whether a and b are the same polynomial.
func equalPoly(a, b Polynomial) bool {
	a, b = normalize(a), normalize(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// xorPoly returns a + b over GF(2).
func xorPoly(a, b Polynomial) Polynomial {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	r := make(Polynomial, n)
	copy(r, a)
	for i, v := range b {
		r[i] ^= v
	}
	return normalize(r)
}

// polyMul returns the carry-less product a*b.
func polyMul(a, b Polynomial) Polynomial {
	a, b = normalize(a), normalize(b)
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	r := make(Polynomial, len(a)+len(b))
	for i, av := range a {
		if av == 0 {
			continue
		}
		for j, bv := range b {
			if bv == 0 {
				continue
			}
			v := carrylessMulByte(av, bv)
			r[i+j] ^= byte(v)
			r[i+j+1] ^= byte(v >> 8)
		}
	}
	return normalize(r)
}

// xorShiftedInPlace XORs src shifted left by shift bits into dst. dst must
// be large enough to hold the shifted polynomial.
func xorShiftedInPlace(dst, src Polynomial, shift int) {
	byteShift, bitShift := shift/8, uint(shift%8)
	for i, v := range src {
		dst[i+byteShift] ^= v << bitShift
		if bitShift > 0 && i+byteShift+1 < len(dst) {
			dst[i+byteShift+1] ^= v >> (8 - bitShift)
		}
	}
}

// polyDivMod divides a by the nonzero polynomial f and returns the quotient
// and the remainder. The remainder has degree lower than the degree of f.
func polyDivMod(a, f Polynomial) (q, r Polynomial) {
	a, f = normalize(a), normalize(f)
	if len(f) == 0 {
		panic("gf256: internal error: polynomial division by zero")
	}
	df := degreeOf(f)
	r = clonePoly(a)
	da := degreeOf(r)
	if da < df {
		return nil, r
	}
	q = make(Polynomial, (da-df)/8+1)
	for da := degreeOf(r); da >= df; da = degreeOf(r) {
		shift := da - df
		q[shift/8] |= 1 << uint(shift%8)
		xorShiftedInPlace(r, f, shift)
	}
	return normalize(q), normalize(r)
}

// polyMod returns a modulo f.
func polyMod(a, f Polynomial) Polynomial {
	_, r := polyDivMod(a, f)
	return r
}

// polyGCD returns the greatest common divisor of a and b. Since every
// polynomial is monic in this representation the gcd is monic as well.
func polyGCD(a, b Polynomial) Polynomial {
	a, b = clonePoly(a), clonePoly(b)
	for len(b) > 0 {
		a, b = b, polyMod(a, b)
	}
	return a
}

// spreadBits maps every byte to its bit-interleaved value: bit i of b moves
// to bit 2*i. It is used for fast squaring.
var spreadBits = func() [256]uint16 {
	var t [256]uint16
	for b := 0; b < 256; b++ {
		for i := 0; i < 8; i++ {
			if b>>uint(i)&1 != 0 {
				t[b] |= 1 << uint(2*i)
			}
		}
	}
	return t
}()

// polySquare returns p*p over GF(2). Squaring is linear in characteristic
// two, so it only spreads the coefficients to the even positions.
func polySquare(p Polynomial) Polynomial {
	p = normalize(p)
	if len(p) == 0 {
		return nil
	}
	r := make(Polynomial, 2*len(p))
	for i, v := range p {
		s := spreadBits[v]
		r[2*i] ^= byte(s)
		r[2*i+1] ^= byte(s >> 8)
	}
	return normalize(r)
}

// polySqrt returns the square root of the perfect square p, that is the
// polynomial q with q*q == p. Coefficients of odd powers of x are ignored,
// so callers must only pass perfect squares.
func polySqrt(p Polynomial) Polynomial {
	p = normalize(p)
	if len(p) == 0 {
		return nil
	}
	r := make(Polynomial, (len(p)+1)/2)
	for i, v := range p {
		for bit := 0; bit < 8; bit++ {
			if v>>uint(bit)&1 == 0 {
				continue
			}
			pos := 8*i + bit
			if pos%2 != 0 {
				continue
			}
			k := pos / 2
			r[k/8] |= 1 << uint(k%8)
		}
	}
	return normalize(r)
}

// polyDerivative returns the formal derivative of p. In characteristic two
// only coefficients of odd powers of x survive, each shifting one position
// down: (x^k)' is x^(k-1) for odd k and zero for even k.
func polyDerivative(p Polynomial) Polynomial {
	p = normalize(p)
	if len(p) == 0 {
		return nil
	}
	r := make(Polynomial, len(p))
	for i, v := range p {
		r[i] = (v & 0xAA) >> 1
	}
	return normalize(r)
}
