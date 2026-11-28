// Package primality implements probabilistic primality tests with a common
// Template Method skeleton. A concrete test only supplies the behaviour of a
// single iteration; the base class validates the arguments, chooses the number
// of rounds from the requested confidence and combines the rounds.
package primality

import (
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
)

// Test is the contract of a probabilistic primality test.
//
// n is the value being tested and minProbability is the desired lower bound on
// the probability that a number reported as prime really is prime. The
// probability must belong to [0.5, 1).
type Test interface {
	Name() string
	IsPrime(n *big.Int, minProbability float64) (bool, error)
}

// Iteration performs one round of a primality test. It returns false as soon
// as the tested number is proven composite; true means that this round did not
// find a witness.
type Iteration func(n *big.Int) (bool, error)

// Base is the abstract probabilistic test. It implements the template method
// IsPrime and delegates exactly one iteration to a callback supplied by a
// concrete test.
type Base struct {
	name               string
	falsePositiveBound float64
	iteration          Iteration
}

// NewBase creates the abstract part of a probabilistic test.
//
// falsePositiveBound is the theoretical upper bound on the probability that
// one round accepts a composite number. Fermat and Solovay-Strassen use 1/2,
// Miller-Rabin uses 1/4.
func NewBase(name string, falsePositiveBound float64, iteration Iteration) (*Base, error) {
	if name == "" {
		return nil, fmt.Errorf("primality: test name must not be empty")
	}
	if math.IsNaN(falsePositiveBound) || falsePositiveBound <= 0 || falsePositiveBound >= 1 {
		return nil, fmt.Errorf("primality: false-positive bound %v must be in (0, 1)", falsePositiveBound)
	}
	if iteration == nil {
		return nil, fmt.Errorf("primality: iteration callback must not be nil")
	}
	return &Base{
		name:               name,
		falsePositiveBound: falsePositiveBound,
		iteration:          iteration,
	}, nil
}

// Name returns the human-readable name of the concrete test.
func (b *Base) Name() string {
	return b.name
}

// Rounds calculates how many independent iterations are required to make the
// cumulative false-positive probability at most 1-minProbability.
func (b *Base) Rounds(minProbability float64) (int, error) {
	if err := validateProbability(minProbability); err != nil {
		return 0, err
	}

	rounds := 1
	errorProbability := b.falsePositiveBound
	for 1-errorProbability < minProbability {
		errorProbability *= b.falsePositiveBound
		rounds++
	}
	return rounds, nil
}

// IsPrime is the template method. It performs the common steps (argument
// validation, trivial cases and round scheduling) and calls the customizable
// single-round callback for each round.
func (b *Base) IsPrime(n *big.Int, minProbability float64) (bool, error) {
	if n == nil {
		return false, fmt.Errorf("primality/%s: value must not be nil", b.name)
	}
	if n.Sign() < 0 {
		return false, fmt.Errorf("primality/%s: value %s must be non-negative", b.name, n)
	}

	rounds, err := b.Rounds(minProbability)
	if err != nil {
		return false, fmt.Errorf("primality/%s: %w", b.name, err)
	}

	if n.Cmp(two) < 0 {
		return false, nil
	}
	if n.Cmp(two) == 0 {
		return true, nil
	}
	if n.Bit(0) == 0 {
		return false, nil
	}

	// Cheap trial division avoids running expensive rounds on obvious
	// composites and handles the small odd primes without special cases in
	// every concrete test.
	for _, small := range smallPrimes {
		prime := big.NewInt(small)
		if n.Cmp(prime) == 0 {
			return true, nil
		}
		if new(big.Int).Mod(n, prime).Sign() == 0 {
			return false, nil
		}
	}

	for round := 1; round <= rounds; round++ {
		passed, err := b.iteration(n)
		if err != nil {
			return false, fmt.Errorf("primality/%s: round %d: %w", b.name, round, err)
		}
		if !passed {
			return false, nil
		}
	}
	return true, nil
}

func validateProbability(minProbability float64) error {
	if math.IsNaN(minProbability) || minProbability < 0.5 || minProbability >= 1 {
		return fmt.Errorf("minimum probability %v must be in [0.5, 1)", minProbability)
	}
	return nil
}

// randomBase returns a uniformly random integer from [2, n-2].
func randomBase(n *big.Int) (*big.Int, error) {
	width := new(big.Int).Sub(n, big.NewInt(3))
	if width.Sign() <= 0 {
		return nil, fmt.Errorf("modulus %s is too small for a random base", n)
	}

	base, err := rand.Int(rand.Reader, width)
	if err != nil {
		return nil, fmt.Errorf("random base: %w", err)
	}
	return base.Add(base, two), nil
}

var two = big.NewInt(2)

// The table is intentionally modest: it only removes the cheapest composites.
// The selected probabilistic test still makes the final decision.
var smallPrimes = [...]int64{3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37}
