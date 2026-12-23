package gf256

// Service provides GF(2^8) element arithmetic. It is stateless: the zero
// value is ready to use and all methods are safe for concurrent use.
type Service struct{}

// Add returns the sum a + b in GF(2^8). Since the characteristic is two,
// addition is XOR of the coefficient bits.
func (Service) Add(a, b byte) byte { return a ^ b }

// Sub returns the difference a - b in GF(2^8). In characteristic two
// subtraction coincides with addition, so the result is a ^ b.
func (Service) Sub(a, b byte) byte { return a ^ b }

// Mul returns the product a*b in GF(2^8), that is the carry-less product
// reduced modulo x^8 + bits(modulus).
//
// The modulus must be irreducible so that the elements form a field. The
// modulus is validated on every call; for a reducible modulus the returned
// error wraps [ErrReducibleModulus] as a [*ModulusError].
func (Service) Mul(a, b, modulus byte) (byte, error) {
	if !isIrreducibleByte(modulus) {
		return 0, &ModulusError{Modulus: modulus}
	}
	return mulByte(a, b, modulus), nil
}

// Inverse returns the multiplicative inverse of a modulo
// x^8 + bits(modulus), that is the element b with a*b == 1.
//
// The modulus must be irreducible; a reducible modulus yields an error
// wrapping [ErrReducibleModulus]. Inverting zero yields an error matching
// [ErrZeroElement].
func (Service) Inverse(a, modulus byte) (byte, error) {
	if !isIrreducibleByte(modulus) {
		return 0, &ModulusError{Modulus: modulus}
	}
	if a == 0 {
		return 0, ErrZeroElement
	}
	return inverseByte(a, modulus), nil
}
