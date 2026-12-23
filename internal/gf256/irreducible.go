package gf256

import "math/bits"

// polyModUint16 returns a modulo b for polynomials packed into the low bits
// of a uint16.
func polyModUint16(a, b uint16) uint16 {
	db := bits.Len16(b) - 1
	for da := bits.Len16(a) - 1; da >= db; da = bits.Len16(a) - 1 {
		a ^= b << uint(da-db)
	}
	return a
}

// gcdUint16 returns the greatest common divisor of polynomials packed into
// uint16 values.
func gcdUint16(a, b uint16) uint16 {
	for b != 0 {
		a, b = b, polyModUint16(a, b)
	}
	return a
}

// isIrreducibleByte applies Rabin's criterion to x^8 + bits(m). The degree
// is eight, so the only prime divisor of the degree is two and it suffices
// to check x^(2^8) == x and gcd(x^(2^4) + x, f) == 1 modulo f.
func isIrreducibleByte(m byte) bool {
	f := uint16(m) | 0x100
	h := byte(0x02) // the polynomial x
	for k := 1; k <= 8; k++ {
		h = squareByte(h, m)
		if k == 4 && gcdUint16(uint16(h)^0x02, f) != 1 {
			return false
		}
	}
	return h == 0x02
}

// IsIrreducible reports whether x^8 + bits(modulus) is irreducible over
// GF(2), that is whether the modulus byte defines the field GF(2^8).
func (Service) IsIrreducible(modulus byte) bool { return isIrreducibleByte(modulus) }

// IrreduciblePolynomials returns the modulus bytes whose polynomial
// x^8 + bits(m) is irreducible over GF(2), in ascending order. The
// collection is computed by testing all 256 byte values rather than being
// hard-coded; it contains exactly 30 entries.
func (Service) IrreduciblePolynomials() []byte {
	out := make([]byte, 0, 30)
	for m := 0; m < 256; m++ {
		if isIrreducibleByte(byte(m)) {
			out = append(out, byte(m))
		}
	}
	return out
}

// IsIrreduciblePolynomial reports whether p is irreducible over GF(2).
//
// The zero polynomial and nonzero constants are not irreducible, since
// irreducibles must be non-units of positive degree, while every
// degree-one polynomial is irreducible. Higher degrees use Rabin's
// criterion: p is irreducible exactly when x^(2^n) == x modulo p and
// gcd(x^(2^(n/q)) - x, p) == 1 for every prime divisor q of n, where n is
// the degree of p.
func (Service) IsIrreduciblePolynomial(p Polynomial) bool { return isIrreduciblePoly(p) }

// isIrreduciblePoly implements Rabin's irreducibility criterion. h tracks
// x^(2^k) modulo p, starting from x for k = 0 and squaring for every next
// k.
func isIrreduciblePoly(p Polynomial) bool {
	p = normalize(p)
	n := degreeOf(p)
	switch {
	case n < 1:
		return false
	case n == 1:
		return true
	}
	x := Polynomial{0x02}
	check := make([]bool, n+1)
	for _, q := range primeDivisors(n) {
		check[n/q] = true
	}
	h := clonePoly(x)
	for k := 1; k <= n; k++ {
		h = polyMod(polySquare(h), p)
		if check[k] && !equalPoly(polyGCD(xorPoly(h, x), p), Polynomial{0x01}) {
			return false
		}
	}
	return equalPoly(h, x)
}

// primeDivisors returns the distinct prime divisors of n in ascending
// order.
func primeDivisors(n int) []int {
	var out []int
	for d := 2; d*d <= n; d++ {
		if n%d != 0 {
			continue
		}
		out = append(out, d)
		for n%d == 0 {
			n /= d
		}
	}
	if n > 1 {
		out = append(out, n)
	}
	return out
}
