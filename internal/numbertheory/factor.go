package numbertheory

import (
	"fmt"
	"math/big"
)

// PrimePower is one term p^exponent of the canonical prime factorization of an
// integer. The terms returned by PrimeFactorization are ordered by increasing
// prime.
type PrimePower struct {
	Prime    *big.Int
	Exponent int
}

// PrimeFactorization returns the canonical factorization of n into prime
// powers, ordered by increasing prime. This is the decomposition guaranteed by
// the fundamental theorem of arithmetic.
//
// The implementation uses trial division by 2 and then by consecutive odd
// integers until the square of the divisor exceeds the remaining cofactor.
// That is the textbook algorithm: it is exact but its cost is O(sqrt(n)), so
// the function is meant for the moderate integers of the lab (n <= 10^5 for
// the roots-of-unity demonstration).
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

	divisor := big.NewInt(3)
	square := new(big.Int)
	remainderMod := new(big.Int)

	for {
		square.Mul(divisor, divisor)
		if square.Cmp(remainder) > 0 {
			break
		}

		if remainderMod.Mod(remainder, divisor).Sign() != 0 {
			divisor.Add(divisor, two)
			continue
		}

		exponent := 0
		for remainderMod.Mod(remainder, divisor).Sign() == 0 {
			remainder.Quo(remainder, divisor)
			exponent++
		}
		factors = append(factors, PrimePower{Prime: new(big.Int).Set(divisor), Exponent: exponent})
		divisor.Add(divisor, two)
	}

	if remainder.Cmp(one) > 0 {
		factors = append(factors, PrimePower{Prime: new(big.Int).Set(remainder), Exponent: 1})
	}
	return factors, nil
}

// EulerPhi returns Euler's totient phi(n), the number of integers in [1, n]
// that are coprime to n. It is computed from the canonical factorization:
//
//	phi(n) = product over p^a || n of (p - 1) * p^(a - 1).
//
// phi(1) is 1 by the standard convention.
func (s *Service) EulerPhi(n *big.Int) (*big.Int, error) {
	factors, err := s.PrimeFactorization(n)
	if err != nil {
		return nil, err
	}
	return s.EulerPhiFromFactors(factors), nil
}

// EulerPhiFromFactors computes phi(n) from the canonical factorization of n,
// which must be the result of PrimeFactorization. The function is useful when
// the factorization has already been computed by the caller.
func (s *Service) EulerPhiFromFactors(factors []PrimePower) *big.Int {
	result := big.NewInt(1)
	for _, factor := range factors {
		term := new(big.Int).Sub(factor.Prime, one)
		for i := 1; i < factor.Exponent; i++ {
			term.Mul(term, factor.Prime)
		}
		result.Mul(result, term)
	}
	return result
}
