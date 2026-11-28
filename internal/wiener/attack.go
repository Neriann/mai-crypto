// Package wiener implements Wiener's continued-fraction attack on RSA and a
// generator of RSA key pairs that are deliberately vulnerable to it.
package wiener

import (
	"crypto_lab2/internal/rsa"
	"errors"
	"fmt"
	"math/big"
)

// ErrAttackFailed reports that no convergent produced a valid factorization of
// the public modulus.
var ErrAttackFailed = errors.New("wiener: attack failed")

// Fraction is one convergent of the continued fraction built from the public
// key components.
type Fraction struct {
	Numerator   *big.Int
	Denominator *big.Int
}

// String formats the convergent as "numerator/denominator".
func (f Fraction) String() string {
	return fmt.Sprintf("%s/%s", f.Numerator, f.Denominator)
}

// Result is the outcome of the attack. On success D and Phi are set together
// with the recovered primes. On failure D and Phi are nil, while Convergents
// still contains every convergent examined by the attack.
type Result struct {
	D           *big.Int
	Phi         *big.Int
	P           *big.Int
	Q           *big.Int
	Convergents []Fraction
}

// Service implements the component functionality of the Wiener attack.
type Service struct{}

// NewService creates the attack service.
func NewService() *Service {
	return &Service{}
}

// ContinuedFraction expands numerator/denominator into simple continued
// fraction coefficients with the Euclidean algorithm.
func (s *Service) ContinuedFraction(numerator, denominator *big.Int) ([]*big.Int, error) {
	if numerator == nil || denominator == nil {
		return nil, fmt.Errorf("wiener: continued fraction arguments must not be nil")
	}
	if numerator.Sign() < 0 || denominator.Sign() <= 0 {
		return nil, fmt.Errorf("wiener: continued fraction needs a non-negative numerator and a positive denominator")
	}

	x := new(big.Int).Set(numerator)
	y := new(big.Int).Set(denominator)
	coefficients := make([]*big.Int, 0)

	for y.Sign() != 0 {
		quotient := new(big.Int)
		remainder := new(big.Int)
		quotient.QuoRem(x, y, remainder)
		coefficients = append(coefficients, quotient)
		x, y = y, remainder
	}
	return coefficients, nil
}

// Convergents computes all convergents of numerator/denominator with the
// standard recurrence
//
//	h_i = a_i*h_{i-1} + h_{i-2},  k_i = a_i*k_{i-1} + k_{i-2}.
func (s *Service) Convergents(numerator, denominator *big.Int) ([]Fraction, error) {
	coefficients, err := s.ContinuedFraction(numerator, denominator)
	if err != nil {
		return nil, err
	}

	hPrev2, hPrev1 := big.NewInt(0), big.NewInt(1)
	kPrev2, kPrev1 := big.NewInt(1), big.NewInt(0)
	convergents := make([]Fraction, 0, len(coefficients))

	for _, coefficient := range coefficients {
		h := new(big.Int).Add(
			new(big.Int).Mul(coefficient, hPrev1),
			hPrev2,
		)
		k := new(big.Int).Add(
			new(big.Int).Mul(coefficient, kPrev1),
			kPrev2,
		)
		convergents = append(convergents, Fraction{Numerator: h, Denominator: k})

		hPrev2, hPrev1 = hPrev1, h
		kPrev2, kPrev1 = kPrev1, k
	}
	return convergents, nil
}

// Attack runs Wiener's attack on a public key.
//
// For every convergent h/k of e/n it checks whether ed-1 is divisible by h,
// recovers phi(n) = (ed-1)/h and solves x^2-(n-phi+1)x+n = 0. A factor pair
// with integer roots confirms the candidate d.
func (s *Service) Attack(publicKey *rsa.PublicKey) (*Result, error) {
	if err := validatePublicKey(publicKey); err != nil {
		return nil, err
	}

	convergents, err := s.Convergents(publicKey.E, publicKey.N)
	if err != nil {
		return nil, err
	}
	result := &Result{Convergents: convergents}

	one := big.NewInt(1)
	fourN := new(big.Int).Lsh(new(big.Int).Set(publicKey.N), 2)

	for i, convergent := range convergents {
		if convergent.Numerator.Sign() == 0 || convergent.Denominator.Sign() == 0 {
			continue
		}

		numerator := new(big.Int).Mul(publicKey.E, convergent.Denominator)
		numerator.Sub(numerator, one)
		if numerator.Sign() <= 0 {
			continue
		}

		phi := new(big.Int)
		remainder := new(big.Int)
		phi.QuoRem(numerator, convergent.Numerator, remainder)
		if remainder.Sign() != 0 {
			continue
		}

		sum := new(big.Int).Sub(publicKey.N, phi)
		sum.Add(sum, one)

		discriminant := new(big.Int).Mul(sum, sum)
		discriminant.Sub(discriminant, fourN)
		if discriminant.Sign() < 0 {
			continue
		}

		root := new(big.Int).Sqrt(discriminant)
		if new(big.Int).Mul(root, root).Cmp(discriminant) != 0 {
			continue
		}

		p := new(big.Int).Add(sum, root)
		p.Rsh(p, 1)
		q := new(big.Int).Sub(sum, root)
		q.Rsh(q, 1)
		if p.Sign() <= 0 || q.Sign() <= 0 {
			continue
		}
		if new(big.Int).Mul(p, q).Cmp(publicKey.N) != 0 {
			continue
		}

		if p.Cmp(q) < 0 {
			p, q = q, p
		}

		result.D = new(big.Int).Set(convergent.Denominator)
		result.Phi = new(big.Int).Set(phi)
		result.P = p
		result.Q = q
		result.Convergents = convergents[:i+1]
		return result, nil
	}

	return result, ErrAttackFailed
}

func validatePublicKey(key *rsa.PublicKey) error {
	if key == nil {
		return fmt.Errorf("wiener: public key must not be nil")
	}
	if key.N == nil || key.E == nil {
		return fmt.Errorf("wiener: public key components must not be nil")
	}
	if key.N.Sign() <= 0 || key.N.Bit(0) == 0 {
		return fmt.Errorf("wiener: modulus must be positive and odd")
	}
	if key.E.Cmp(big.NewInt(2)) <= 0 || key.E.Bit(0) == 0 {
		return fmt.Errorf("wiener: public exponent must be odd and greater than 2")
	}
	if key.E.Cmp(key.N) >= 0 {
		return fmt.Errorf("wiener: public exponent must be smaller than the modulus")
	}
	return nil
}
