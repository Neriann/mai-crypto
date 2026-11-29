// Package gf256 implements arithmetic in the field GF(2^8), polynomial
// arithmetic over the binary field GF(2), irreducibility testing and
// factorization of binary polynomials.
//
// # Representation
//
// An element of GF(2^8) is a byte: bit i is the coefficient of x^i. A
// reduction modulus is a byte m denoting the degree-eight polynomial
// x^8 + bits(m); the coefficient of x^8 is implicit. For example the modulus
// byte 0x1B (0b0001_1011) denotes the AES polynomial
// x^8 + x^4 + x^3 + x + 1.
//
// Binary polynomials of arbitrary degree are represented by [Polynomial], a
// little-endian bit stream: the coefficient of x^i is bit (i%8) of p[i/8].
// For instance Polynomial{0x1B, 0x01} is the polynomial with the modulus
// byte 0x1B. The zero polynomial is the empty stream and has degree -1; a
// nonzero constant polynomial occupies a single byte.
//
// # Algorithms
//
// Addition and subtraction are XOR. Multiplication is carry-less polynomial
// multiplication followed by reduction modulo x^8 + bits(m). Inverses use
// square-and-multiply: the multiplicative group has order 255, so
// a^(2^8-2) = a^254 is the inverse of a nonzero a.
//
// Because the operations are field operations only for an irreducible
// modulus, [Service.Mul] and [Service.Inverse] validate the modulus on every
// call with Rabin's irreducibility test; [NewField] performs the same check
// once and returns a [Field] whose operations are unchecked. Arbitrary
// degree irreducibility testing in [Service.IsIrreduciblePolynomial] also
// uses Rabin's criterion, and [Service.IrreduciblePolynomials] is computed
// by testing all 256 possible modulus bytes rather than hard-coded.
//
// Factorization first separates square-free parts with the formal derivative
// and polynomial gcds (the derivative of a square vanishes in characteristic
// two, so perfect squares are halved), then factors each square-free part
// with Berlekamp's algorithm, which computes the kernel of the q-matrix over
// GF(2) and splits factors by gcd with nonconstant kernel elements.
//
// # Error convention
//
// Following the Go convention, operations that are undefined for some inputs
// report an error instead of panicking. A reducible modulus yields a
// [*ModulusError], which wraps [ErrReducibleModulus] so that callers can
// match it with errors.Is and inspect it with errors.As. Inverting zero
// yields [ErrZeroElement], and factoring the zero polynomial yields a plain
// error. All error strings start with "gf256: ".
package gf256

import (
	"errors"
	"fmt"
)

// Polynomial is a binary polynomial stored as a little-endian bit stream:
// the coefficient of x^i is bit (i%8) of p[i/8]. The zero polynomial is the
// empty stream (or any stream of zero bytes) and has degree -1.
type Polynomial []byte

// Factor is one irreducible factor in a factorization of a binary
// polynomial. Multiplicity is the power to which the factor occurs.
type Factor struct {
	// Polynomial is the monic irreducible factor.
	Polynomial Polynomial
	// Multiplicity is the positive power with which the factor occurs.
	Multiplicity int
}

// ErrReducibleModulus reports that a modulus byte does not describe an
// irreducible polynomial, so arithmetic modulo it does not form a field.
var ErrReducibleModulus = errors.New("gf256: modulus polynomial is reducible")

// ErrZeroElement reports an attempt to invert the zero element of GF(2^8).
var ErrZeroElement = errors.New("gf256: zero element has no multiplicative inverse")

// ModulusError describes a modulus byte whose polynomial is not
// irreducible. It wraps [ErrReducibleModulus], so errors.Is and errors.As
// both work with it.
type ModulusError struct {
	// Modulus is the offending modulus byte.
	Modulus byte
}

// Error implements the error interface.
func (e *ModulusError) Error() string {
	return fmt.Sprintf("gf256: modulus 0x%02X is not irreducible", e.Modulus)
}

// Unwrap returns [ErrReducibleModulus] so that errors.Is matches it.
func (e *ModulusError) Unwrap() error { return ErrReducibleModulus }
