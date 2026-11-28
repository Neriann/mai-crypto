// Package numbertheory implements the number-theoretic primitives required by
// the RSA lab: the Legendre and Jacobi symbols, three GCD algorithms, modular
// exponentiation and inversion, Euler's totient and the Carmichael function.
package numbertheory

import (
	"fmt"
	"math/big"
)

// Service is a stateless collection of number-theoretic operations. It keeps
// no data between calls, so a single instance can be shared by all users of
// the package.
type Service struct{}

// NewService creates a number-theory service.
func NewService() *Service {
	return &Service{}
}

// Bezout is the result of the extended Euclidean algorithm:
// GCD = A*X + B*Y.
type Bezout struct {
	GCD *big.Int
	X   *big.Int
	Y   *big.Int
}

// Legendre calculates the Legendre symbol (a/p) using Euler's criterion
// a^((p-1)/2) = (a/p) (mod p). The modulus p must be an odd prime.
func (s *Service) Legendre(a, p *big.Int) (int, error) {
	if a == nil || p == nil {
		return 0, fmt.Errorf("numbertheory: Legendre arguments must not be nil")
	}
	if p.Sign() <= 0 || p.Cmp(two) <= 0 || p.Bit(0) == 0 {
		return 0, fmt.Errorf("numbertheory: Legendre modulus %s must be an odd prime greater than 2", p)
	}

	reduced := new(big.Int).Mod(a, p)
	if reduced.Sign() == 0 {
		return 0, nil
	}

	exponent := new(big.Int).Sub(p, one)
	exponent.Rsh(exponent, 1)

	value, err := s.ModPow(reduced, exponent, p)
	if err != nil {
		return 0, err
	}

	minusOne := new(big.Int).Sub(p, one)
	switch {
	case value.Cmp(one) == 0:
		return 1, nil
	case value.Cmp(minusOne) == 0:
		return -1, nil
	default:
		return 0, fmt.Errorf("numbertheory: modulus %s is not prime", p)
	}
}

// Jacobi calculates the Jacobi symbol (a/n) with the quadratic reciprocity
// law. The modulus n must be positive and odd; n = 1 is allowed.
func (s *Service) Jacobi(a, n *big.Int) (int, error) {
	if a == nil || n == nil {
		return 0, fmt.Errorf("numbertheory: Jacobi arguments must not be nil")
	}
	if n.Sign() <= 0 || n.Bit(0) == 0 {
		return 0, fmt.Errorf("numbertheory: Jacobi modulus %s must be positive and odd", n)
	}

	a = new(big.Int).Mod(a, n)
	n = new(big.Int).Set(n)

	symbol := 1
	for a.Sign() != 0 {
		for a.Bit(0) == 0 {
			a.Rsh(a, 1)
			remainder := new(big.Int).Mod(n, eight).Int64()
			if remainder == 3 || remainder == 5 {
				symbol = -symbol
			}
		}

		a, n = n, a

		if new(big.Int).Mod(a, four).Int64() == 3 &&
			new(big.Int).Mod(n, four).Int64() == 3 {
			symbol = -symbol
		}

		a.Mod(a, n)
	}

	if n.Cmp(one) == 0 {
		return symbol, nil
	}
	return 0, nil
}

// GCD calculates the greatest common divisor with the classical Euclidean
// algorithm.
func (s *Service) GCD(a, b *big.Int) (*big.Int, error) {
	if a == nil || b == nil {
		return nil, fmt.Errorf("numbertheory: GCD arguments must not be nil")
	}

	x := new(big.Int).Abs(a)
	y := new(big.Int).Abs(b)

	for y.Sign() != 0 {
		remainder := new(big.Int).Mod(x, y)
		x, y = y, remainder
	}
	return x, nil
}

// ExtendedGCD calculates the greatest common divisor and the coefficients of
// the Bezout identity with the extended Euclidean algorithm.
func (s *Service) ExtendedGCD(a, b *big.Int) (*Bezout, error) {
	if a == nil || b == nil {
		return nil, fmt.Errorf("numbertheory: extended GCD arguments must not be nil")
	}

	oldR := new(big.Int).Abs(a)
	r := new(big.Int).Abs(b)
	oldX, x := big.NewInt(1), big.NewInt(0)
	oldY, y := big.NewInt(0), big.NewInt(1)

	for r.Sign() != 0 {
		quotient := new(big.Int).Quo(oldR, r)

		nextR := new(big.Int).Sub(oldR, new(big.Int).Mul(quotient, r))
		nextX := new(big.Int).Sub(oldX, new(big.Int).Mul(quotient, x))
		nextY := new(big.Int).Sub(oldY, new(big.Int).Mul(quotient, y))

		oldR, r = r, nextR
		oldX, x = x, nextX
		oldY, y = y, nextY
	}

	if a.Sign() < 0 {
		oldX.Neg(oldX)
	}
	if b.Sign() < 0 {
		oldY.Neg(oldY)
	}

	return &Bezout{GCD: oldR, X: oldX, Y: oldY}, nil
}

// BinaryGCD calculates the greatest common divisor with Stein's binary
// algorithm, which uses only subtraction and division by two.
func (s *Service) BinaryGCD(a, b *big.Int) (*big.Int, error) {
	if a == nil || b == nil {
		return nil, fmt.Errorf("numbertheory: binary GCD arguments must not be nil")
	}

	x := new(big.Int).Abs(a)
	y := new(big.Int).Abs(b)

	if x.Sign() == 0 {
		return y, nil
	}
	if y.Sign() == 0 {
		return x, nil
	}

	shift := uint(0)
	for x.Bit(0) == 0 && y.Bit(0) == 0 {
		x.Rsh(x, 1)
		y.Rsh(y, 1)
		shift++
	}

	for x.Bit(0) == 0 {
		x.Rsh(x, 1)
	}

	for {
		for y.Bit(0) == 0 {
			y.Rsh(y, 1)
		}
		if x.Cmp(y) > 0 {
			x, y = y, x
		}
		y.Sub(y, x)
		if y.Sign() == 0 {
			break
		}
	}

	return x.Lsh(x, shift), nil
}

// ModPow calculates base^exponent mod modulus with the binary
// square-and-multiply algorithm. A negative exponent is supported when the
// base is invertible modulo the modulus.
func (s *Service) ModPow(base, exponent, modulus *big.Int) (*big.Int, error) {
	if base == nil || exponent == nil || modulus == nil {
		return nil, fmt.Errorf("numbertheory: modular exponentiation arguments must not be nil")
	}
	if modulus.Sign() <= 0 {
		return nil, fmt.Errorf("numbertheory: modulus %s must be positive", modulus)
	}
	if modulus.Cmp(one) == 0 {
		return big.NewInt(0), nil
	}

	b := new(big.Int).Mod(base, modulus)
	e := new(big.Int).Set(exponent)

	if e.Sign() < 0 {
		inverse, err := s.ModInverse(b, modulus)
		if err != nil {
			return nil, fmt.Errorf("numbertheory: negative exponent: %w", err)
		}
		b = inverse
		e.Neg(e)
	}

	result := big.NewInt(1)
	for i := e.BitLen() - 1; i >= 0; i-- {
		result.Mul(result, result)
		result.Mod(result, modulus)
		if e.Bit(i) == 1 {
			result.Mul(result, b)
			result.Mod(result, modulus)
		}
	}
	return result, nil
}

// ModInverse calculates the multiplicative inverse of a modulo m with the
// extended Euclidean algorithm.
func (s *Service) ModInverse(a, m *big.Int) (*big.Int, error) {
	if a == nil || m == nil {
		return nil, fmt.Errorf("numbertheory: modular inverse arguments must not be nil")
	}
	if m.Sign() <= 0 {
		return nil, fmt.Errorf("numbertheory: inverse modulus %s must be positive", m)
	}
	if m.Cmp(one) == 0 {
		return big.NewInt(0), nil
	}

	result, err := s.ExtendedGCD(a, m)
	if err != nil {
		return nil, err
	}
	if result.GCD.Cmp(one) != 0 {
		return nil, fmt.Errorf("numbertheory: %s is not invertible modulo %s", a, m)
	}
	return new(big.Int).Mod(result.X, m), nil
}
