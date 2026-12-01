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

// isIrreducibleByte checks x^8 + bits(m) over GF(2).
func isIrreducibleByte(m byte) bool {
	f := uint16(m) | 0x100
	// By the factor theorem, roots 0 and 1 give factors x and x+1.
	if f&1 == 0 || bits.OnesCount16(f)&1 == 0 {
		return false
	}
	// A proper factor must occur at or below half the degree of f if f is reducible.
	for d := 2; d <= 4; d++ {
		leading := uint16(1) << d
		for divisor := leading; divisor < leading<<1; divisor++ {
			if polyModUint16(f, divisor) == 0 {
				return false
			}
		}
	}
	return true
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
func (Service) IsIrreduciblePolynomial(p Polynomial) bool {
	p = normalize(p)
	n := degreeOf(p)
	switch {
	case n < 1:
		return false
	case n == 1:
		return true
	}

	// f(0) is the constant coefficient and f(1) is the parity of the set bits.
	if p[0]&1 == 0 {
		return false
	}
	parity := 0
	for _, coefficients := range p {
		parity ^= bits.OnesCount8(coefficients) & 1
	}
	if parity == 0 {
		return false
	}
	for d := 2; d <= n/2; d++ {
		for divisor := newTrialDivisor(d); ; {
			if len(polyMod(p, divisor)) == 0 {
				return false
			}
			if !nextTrialDivisor(divisor, d) {
				break
			}
		}
	}
	return true
}

// newTrialDivisor returns x^d, the first monic divisor of degree d.
func newTrialDivisor(d int) Polynomial {
	p := make(Polynomial, d/8+1)
	p[d/8] = 1 << (d % 8)
	return p
}

// nextTrialDivisor increments the lower d bits with carry between bytes.
func nextTrialDivisor(p Polynomial, d int) bool {
	for i := range p[:len(p)-1] {
		if p[i] != 0xFF {
			p[i]++
			return true
		}
		p[i] = 0
	}
	// The last divisor of this degree has all coefficients set.
	last := len(p) - 1
	max := byte((uint16(2) << (d % 8)) - 1)
	if p[last] == max {
		return false
	}
	p[last]++
	return true
}
