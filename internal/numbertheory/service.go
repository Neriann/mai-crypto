// Package numbertheory implements the number-theoretic primitives used by the
// fourth cryptography lab: the Euclidean algorithm, modular exponentiation,
// canonical prime factorization, Euler's totient and the Miller-Rabin
// primality test.
//
// The package works on math/big integers but uses only their arithmetic
// methods (Set, Abs, Add, Sub, Mul, Quo, Rem, Mod, Rsh, Lsh, Cmp, Sign, Bit and
// BitLen). The algorithms themselves are implemented here; math/big's own GCD,
// Exp, ModInverse and ProbablyPrime are not called. All operations are
// stateless, so the zero Service is ready to use and safe for concurrent calls.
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

// GCD returns the greatest common divisor of a and b with the classical
// Euclidean algorithm. The result is always non-negative.
func (s *Service) GCD(a, b *big.Int) (*big.Int, error) {
	if a == nil || b == nil {
		return nil, fmt.Errorf("numbertheory: GCD arguments must not be nil")
	}

	x := new(big.Int).Abs(a)
	y := new(big.Int).Abs(b)
	remainder := new(big.Int)

	for y.Sign() != 0 {
		remainder.Rem(x, y)
		x.Set(y)
		y.Set(remainder)
	}
	return x, nil
}

// ModPow returns base^exponent mod modulus with the binary square-and-multiply
// algorithm. The exponent must be non-negative; a negative exponent would
// require a modular inverse, which is outside the scope of this package.
func (s *Service) ModPow(base, exponent, modulus *big.Int) (*big.Int, error) {
	if base == nil || exponent == nil || modulus == nil {
		return nil, fmt.Errorf("numbertheory: modular exponentiation arguments must not be nil")
	}
	if modulus.Sign() <= 0 {
		return nil, fmt.Errorf("numbertheory: modulus %s must be positive", modulus)
	}
	if exponent.Sign() < 0 {
		return nil, fmt.Errorf("numbertheory: exponent %s must be non-negative", exponent)
	}
	if modulus.Cmp(one) == 0 {
		return big.NewInt(0), nil
	}

	b := new(big.Int).Mod(base, modulus)
	e := new(big.Int).Set(exponent)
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
