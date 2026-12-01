// Package rootsofunity finds primitive roots of unity modulo n: generators of
// the multiplicative group Z_n^*, that is elements whose multiplicative order
// equals Euler's totient phi(n).
//
// # Existence and count
//
// Primitive roots of unity modulo n exist exactly for n = 2, n = 4, n = p^k
// and n = 2*p^k, where p is an odd prime and k >= 1. For every other n >= 2
// there are none. When they exist there are exactly phi(phi(n)) of them.
// This is the classical structure theorem of the multiplicative group modulo n
// and the first hint of the assignment.
//
// # Criterion
//
// The second hint states that g is a primitive root of unity modulo n exactly
// when n has the form above, g^phi(n) = 1 (mod n) and for every prime p that
// divides phi(n) the power g^(phi(n)/p) is not 1 modulo n. IsPrimitiveRoot
// implements this criterion. Enumerate uses it to find one generator g and
// then applies the third hint: all phi(phi(n)) primitive roots are the powers
// g^i with gcd(i, phi(n)) = 1.
//
// The package is stateless: the zero Service is ready to use and methods are
// safe for concurrent calls. Elements are represented by math/big integers so
// that the arithmetic follows the lab convention, but enumeration is intended
// for the moderate moduli of the demonstration (n <= 10^5); the Euler totient
// of n must not exceed maxEulerPhi, because the enumeration sieve is allocated
// for phi(n) entries.
package rootsofunity

import (
	"errors"
	"fmt"
	"math/big"

	"crypto/internal/numbertheory"
)

// maxEulerPhi bounds phi(n) for enumeration. The sieve and the jump table of
// Enumerate are indexed by exponents in [1, phi(n)]; 2^22 entries are enough
// for the demonstration bound n <= 10^5 with a wide margin and keep the memory
// use of a single call reasonable.
const maxEulerPhi = 1 << 22

// Errors returned by the package.
var (
	// ErrInvalidModulus reports a null, non-positive or unit modulus.
	ErrInvalidModulus = errors.New("rootsofunity: modulus must be at least 2")
	// ErrNoPrimitiveRoots reports a modulus whose multiplicative group is not
	// cyclic, so primitive roots of unity do not exist.
	ErrNoPrimitiveRoots = errors.New("rootsofunity: no primitive roots of unity modulo n")
	// ErrEnumerationLimit reports that phi(n) is too large to enumerate.
	ErrEnumerationLimit = errors.New("rootsofunity: Euler totient exceeds the enumeration limit")
)

// Service provides operations on primitive roots of unity. It is stateless:
// the zero value is ready to use.
type Service struct{}

// NewService creates a roots-of-unity service.
func NewService() *Service {
	return &Service{}
}

// Exists reports whether primitive roots of unity modulo n exist, that is
// whether Z_n^* is cyclic. The answer follows the structure theorem: n must be
// 2, 4, p^k or 2*p^k for an odd prime p and k >= 1.
func (s Service) Exists(n *big.Int) (bool, error) {
	structure, _, err := decompose(n)
	if err != nil {
		return false, err
	}
	return structure.cyclic, nil
}

// Count returns phi(phi(n)) for a modulus that has primitive roots of unity and
// zero for every other modulus. phi(2) = 1, so Count(2) = 1.
func (s Service) Count(n *big.Int) (*big.Int, error) {
	structure, factors, err := decompose(n)
	if err != nil {
		return nil, err
	}
	if !structure.cyclic {
		return big.NewInt(0), nil
	}

	nt := numbertheory.Service{}
	phi := nt.EulerPhiFromFactors(factors)
	return nt.EulerPhi(phi)
}

// IsPrimitiveRoot reports whether g is a primitive root of unity modulo n,
// that is whether the multiplicative order of g equals phi(n).
//
// The check follows the second hint: n must have the required form,
// g^phi(n) = 1 (mod n), and g^(phi(n)/p) != 1 (mod n) for every prime p that
// divides phi(n). The element g must lie in [0, n).
func (s Service) IsPrimitiveRoot(n, g *big.Int) (bool, error) {
	if err := validateModulus(n); err != nil {
		return false, err
	}
	if g == nil {
		return false, fmt.Errorf("rootsofunity: primitive root argument must not be nil")
	}
	if g.Sign() < 0 || g.Cmp(n) >= 0 {
		return false, fmt.Errorf("rootsofunity: element %s is outside [0, %s)", g, n)
	}

	structure, factors, err := decompose(n)
	if err != nil {
		return false, err
	}
	if !structure.cyclic {
		return false, nil
	}

	nt := numbertheory.Service{}
	phi := nt.EulerPhiFromFactors(factors)
	phiFactors, err := nt.PrimeFactorization(phi)
	if err != nil {
		return false, err
	}
	return isPrimitiveByOrder(nt, n, g, phi, phiFactors)
}

// PrimitiveRoots returns all primitive roots of unity modulo n in ascending
// order of their exponent i in g^i, where g is the smallest primitive root.
//
// The method materialises phi(phi(n)) elements, so it is intended for the
// moderate moduli of the lab. A modulus without primitive roots yields
// ErrNoPrimitiveRoots.
func (s Service) PrimitiveRoots(n *big.Int) ([]*big.Int, error) {
	count, err := s.Count(n)
	if err != nil {
		return nil, err
	}
	if count.Sign() == 0 {
		return nil, fmt.Errorf("%w: %s", ErrNoPrimitiveRoots, n)
	}

	roots := make([]*big.Int, 0, int(count.Int64()))
	err = s.Enumerate(n, func(root *big.Int) error {
		roots = append(roots, new(big.Int).Set(root))
		return nil
	})
	if err != nil {
		return nil, err
	}
	return roots, nil
}

// Enumerate calls visit for every primitive root of unity modulo n. The roots
// are produced in ascending order of the exponent i in g^i and visit must not
// retain the argument: the same big.Int is reused for every root. A caller
// that needs the values later has to copy them, as PrimitiveRoots does.
//
// A modulus without primitive roots yields ErrNoPrimitiveRoots; an error
// returned by visit stops the enumeration and is returned unchanged.
func (s Service) Enumerate(n *big.Int, visit func(root *big.Int) error) error {
	if visit == nil {
		return fmt.Errorf("rootsofunity: visit callback must not be nil")
	}

	structure, factors, err := decompose(n)
	if err != nil {
		return err
	}
	if !structure.cyclic {
		return fmt.Errorf("%w: %s", ErrNoPrimitiveRoots, n)
	}

	nt := numbertheory.Service{}
	phi := nt.EulerPhiFromFactors(factors)
	limit := big.NewInt(maxEulerPhi)
	if phi.Cmp(limit) > 0 {
		return fmt.Errorf("%w: phi(%s) = %s", ErrEnumerationLimit, n, phi)
	}

	phiFactors, err := nt.PrimeFactorization(phi)
	if err != nil {
		return err
	}

	generator, err := s.primitiveRoot(nt, n, phi, phiFactors)
	if err != nil {
		return err
	}

	modulus := int(phi.Int64())
	// coprime[i] is true when gcd(i, phi(n)) = 1. The sieve marks the
	// multiples of every prime divisor of phi(n).
	coprime := make([]bool, modulus+1)
	for i := 1; i <= modulus; i++ {
		coprime[i] = true
	}
	for _, factor := range phiFactors {
		prime := int(factor.Prime.Int64())
		for multiple := prime; multiple <= modulus; multiple += prime {
			coprime[multiple] = false
		}
	}

	// Consecutive coprime exponents are at most maxGap apart. The jump table
	// stores g^gap for every gap, so each root costs one multiplication.
	maxGap := 0
	previous := 1
	for i := 2; i <= modulus; i++ {
		if coprime[i] {
			if gap := i - previous; gap > maxGap {
				maxGap = gap
			}
			previous = i
		}
	}

	jumps := make([]*big.Int, maxGap+1)
	if maxGap >= 1 {
		jumps[1] = new(big.Int).Set(generator)
		for gap := 2; gap <= maxGap; gap++ {
			jumps[gap] = new(big.Int).Mul(jumps[gap-1], generator)
			jumps[gap].Mod(jumps[gap], n)
		}
	}

	// The exponent 1 is coprime to every phi(n), so g itself is always a root.
	power := new(big.Int).Set(generator)
	if err := visit(power); err != nil {
		return err
	}
	previous = 1
	for i := 2; i <= modulus; i++ {
		if !coprime[i] {
			continue
		}
		power.Mul(power, jumps[i-previous])
		power.Mod(power, n)
		if err := visit(power); err != nil {
			return err
		}
		previous = i
	}
	return nil
}

// primitiveRoot returns the smallest positive integer g that is a primitive
// root of unity modulo n. Such a g exists whenever the caller has already
// confirmed the existence criterion.
func (s Service) primitiveRoot(nt numbertheory.Service, n, phi *big.Int, phiFactors []numbertheory.PrimePower) (*big.Int, error) {
	candidate := big.NewInt(1)
	step := big.NewInt(1)
	for candidate.Cmp(n) < 0 {
		primitive, err := isPrimitiveByOrder(nt, n, candidate, phi, phiFactors)
		if err != nil {
			return nil, err
		}
		if primitive {
			return new(big.Int).Set(candidate), nil
		}
		candidate.Add(candidate, step)
	}
	return nil, fmt.Errorf("%w: no generator found for %s", ErrNoPrimitiveRoots, n)
}

// isPrimitiveByOrder implements the second hint: the order of g modulo n is
// phi(n) exactly when g^phi(n) = 1 and g^(phi(n)/p) != 1 for every prime
// divisor p of phi(n).
func isPrimitiveByOrder(nt numbertheory.Service, n, g, phi *big.Int, phiFactors []numbertheory.PrimePower) (bool, error) {
	one := big.NewInt(1)
	power, err := nt.ModPow(g, phi, n)
	if err != nil {
		return false, err
	}
	if power.Cmp(one) != 0 {
		return false, nil
	}

	for _, factor := range phiFactors {
		exponent := new(big.Int).Quo(phi, factor.Prime)
		power, err := nt.ModPow(g, exponent, n)
		if err != nil {
			return false, err
		}
		if power.Cmp(one) == 0 {
			return false, nil
		}
	}
	return true, nil
}

// validateModulus checks the shared precondition n >= 2.
func validateModulus(n *big.Int) error {
	if n == nil {
		return fmt.Errorf("%w: nil", ErrInvalidModulus)
	}
	if n.Cmp(big.NewInt(2)) < 0 {
		return fmt.Errorf("%w: got %s", ErrInvalidModulus, n)
	}
	return nil
}

// structure describes the factorization of n in the terms of the existence
// theorem.
type structure struct {
	// twos is the exponent of 2 in the factorization of n.
	twos int
	// oddPrimeCount is the number of distinct odd primes in n.
	oddPrimeCount int
	// cyclic reports whether Z_n^* is cyclic, that is whether primitive roots
	// of unity exist.
	cyclic bool
}

// decompose checks the existence criterion for n >= 2 and returns the
// canonical factorization it has already computed.
func decompose(n *big.Int) (structure, []numbertheory.PrimePower, error) {
	if err := validateModulus(n); err != nil {
		return structure{}, nil, err
	}

	nt := numbertheory.Service{}
	factors, err := nt.PrimeFactorization(n)
	if err != nil {
		return structure{}, nil, err
	}

	result := structure{}
	for _, factor := range factors {
		if factor.Prime.Cmp(big.NewInt(2)) == 0 {
			result.twos = factor.Exponent
			continue
		}
		result.oddPrimeCount++
	}

	switch {
	case result.oddPrimeCount == 0:
		// Pure power of two: only 2 and 4 have a cyclic unit group.
		result.cyclic = result.twos == 1 || result.twos == 2
	case result.oddPrimeCount == 1:
		// An odd prime power, possibly multiplied by 2.
		result.cyclic = result.twos <= 1
	default:
		result.cyclic = false
	}
	return result, factors, nil
}
