package numbertheory

import (
	"fmt"
	"math"
	"math/big"
)

// PrimePower is one term of the canonical prime factorization of an integer.
type PrimePower struct {
	Prime    *big.Int
	Exponent int
}

// PrimeFactorization returns the canonical factorization of n into prime
// powers, ordered by increasing prime. This is the decomposition guaranteed by
// the fundamental theorem of arithmetic.
func (s *Service) PrimeFactorization(n *big.Int) ([]PrimePower, error) {
	if n == nil {
		return nil, fmt.Errorf("numbertheory: factorization argument must not be nil")
	}
	if n.Sign() <= 0 {
		return nil, fmt.Errorf("numbertheory: factorization argument %s must be positive", n)
	}

	remainder := new(big.Int).Set(n)
	factors := make([]PrimePower, 0)

	if remainder.Bit(0) == 0 {
		exponent := 0
		for remainder.Bit(0) == 0 {
			remainder.Rsh(remainder, 1)
			exponent++
		}
		factors = append(factors, PrimePower{Prime: big.NewInt(2), Exponent: exponent})
	}

	for divisor := big.NewInt(3); ; divisor.Add(divisor, two) {
		square := new(big.Int).Mul(divisor, divisor)
		if square.Cmp(remainder) > 0 {
			break
		}

		if new(big.Int).Mod(remainder, divisor).Sign() != 0 {
			continue
		}

		exponent := 0
		for new(big.Int).Mod(remainder, divisor).Sign() == 0 {
			remainder.Quo(remainder, divisor)
			exponent++
		}
		factors = append(factors, PrimePower{Prime: new(big.Int).Set(divisor), Exponent: exponent})
	}

	if remainder.Cmp(one) > 0 {
		factors = append(factors, PrimePower{Prime: remainder, Exponent: 1})
	}
	return factors, nil
}

// EulerPhiByDefinition calculates Euler's totient by its definition:
// the number of integers in [1, n] that are coprime to n.
func (s *Service) EulerPhiByDefinition(n *big.Int) (*big.Int, error) {
	if n == nil {
		return nil, fmt.Errorf("numbertheory: totient argument must not be nil")
	}
	if n.Sign() <= 0 {
		return nil, fmt.Errorf("numbertheory: totient argument %s must be positive", n)
	}

	count := int64(0)
	for k := big.NewInt(1); k.Cmp(n) <= 0; k.Add(k, one) {
		gcd, err := s.GCD(k, n)
		if err != nil {
			return nil, err
		}
		if gcd.Cmp(one) == 0 {
			count++
		}
	}
	return big.NewInt(count), nil
}

// EulerPhiByFactorization calculates Euler's totient from the canonical prime
// factorization: phi(n) = product (p_i - 1) * p_i^(a_i - 1).
func (s *Service) EulerPhiByFactorization(n *big.Int) (*big.Int, error) {
	factors, err := s.PrimeFactorization(n)
	if err != nil {
		return nil, err
	}

	result := big.NewInt(1)
	for _, factor := range factors {
		term := new(big.Int).Sub(factor.Prime, one)
		for i := 1; i < factor.Exponent; i++ {
			term.Mul(term, factor.Prime)
		}
		result.Mul(result, term)
	}
	return result, nil
}

// EulerPhiByDFT calculates Euler's totient through the discrete Fourier
// transform identity
//
//	phi(n) = sum(k = 1..n) gcd(k, n) * cos(2*pi*k/n).
//
// The sum is accumulated in float64 with Kahan compensation and rounded to the
// nearest integer. Because the identity is evaluated numerically, values above
// 2^53 are rejected: they cannot be represented exactly by the floating-point
// argument conversion anyway.
func (s *Service) EulerPhiByDFT(n *big.Int) (*big.Int, error) {
	if n == nil {
		return nil, fmt.Errorf("numbertheory: totient argument must not be nil")
	}
	if n.Sign() <= 0 {
		return nil, fmt.Errorf("numbertheory: totient argument %s must be positive", n)
	}
	if n.BitLen() > 53 {
		return nil, fmt.Errorf("numbertheory: DFT totient is limited to n < 2^53, got %d bits", n.BitLen())
	}

	nf, _ := new(big.Float).SetInt(n).Float64()
	if math.IsInf(nf, 0) || math.IsNaN(nf) {
		return nil, fmt.Errorf("numbertheory: cannot represent %s as a float", n)
	}

	sum, compensation := 0.0, 0.0
	for k := big.NewInt(1); k.Cmp(n) <= 0; k.Add(k, one) {
		gcd, err := s.GCD(k, n)
		if err != nil {
			return nil, err
		}

		kf, _ := new(big.Float).SetInt(k).Float64()
		gf, _ := new(big.Float).SetInt(gcd).Float64()

		term := gf * math.Cos(2*math.Pi*kf/nf)

		// Kahan summation keeps the rounding error of the long sum small.
		y := term - compensation
		t := sum + y
		compensation = (t - sum) - y
		sum = t
	}

	if math.IsInf(sum, 0) || math.IsNaN(sum) {
		return nil, fmt.Errorf("numbertheory: DFT sum for %s is not finite", n)
	}
	return big.NewInt(int64(math.Round(sum))), nil
}

// CarmichaelLambda calculates the Carmichael function through the canonical
// prime factorization:
//
//	lambda(p^a) = phi(p^a) for odd p or a <= 2,
//	lambda(2^a) = 2^(a-2) for a >= 3,
//	lambda(n)   = lcm of the prime-power values.
func (s *Service) CarmichaelLambda(n *big.Int) (*big.Int, error) {
	factors, err := s.PrimeFactorization(n)
	if err != nil {
		return nil, err
	}

	lambda := big.NewInt(1)
	for _, factor := range factors {
		term := big.NewInt(1)
		if factor.Prime.Cmp(two) == 0 && factor.Exponent >= 3 {
			term.Lsh(term, uint(factor.Exponent-2))
		} else {
			term.Sub(factor.Prime, one)
			for i := 1; i < factor.Exponent; i++ {
				term.Mul(term, factor.Prime)
			}
		}

		gcd, err := s.GCD(lambda, term)
		if err != nil {
			return nil, err
		}
		lambda.Quo(lambda, gcd)
		lambda.Mul(lambda, term)
	}
	return lambda, nil
}
