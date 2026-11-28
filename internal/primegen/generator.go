// Package primegen generates random probable primes of a requested bit length
// with a caller-supplied probabilistic primality test.
package primegen

import (
	"crypto/rand"
	"crypto_lab2/internal/primality"
	"fmt"
	"math"
	"math/big"
)

// Generator produces random primes with a fixed bit length. It is stateless
// between calls and can be reused for an arbitrary number of primes.
type Generator struct {
	test           primality.Test
	bits           int
	minProbability float64
}

// New creates a prime generator. The generator checks candidates with test at
// the requested confidence; the bit length applies to each generated
// candidate.
func New(test primality.Test, bits int, minProbability float64) (*Generator, error) {
	if test == nil {
		return nil, fmt.Errorf("primegen: primality test must not be nil")
	}
	if bits < 16 {
		return nil, fmt.Errorf("primegen: bit length %d is too small, need at least 16", bits)
	}
	if math.IsNaN(minProbability) || minProbability < 0.5 || minProbability >= 1 {
		return nil, fmt.Errorf("primegen: minimum probability %v must be in [0.5, 1)", minProbability)
	}
	return &Generator{test: test, bits: bits, minProbability: minProbability}, nil
}

// Bits returns the bit length of generated primes.
func (g *Generator) Bits() int {
	return g.bits
}

// Next returns a new random probable prime. The two most significant bits are
// set, so the value always has exactly the requested bit length.
func (g *Generator) Next() (*big.Int, error) {
	for {
		candidate, err := g.candidate()
		if err != nil {
			return nil, err
		}

		if hasSmallFactor(candidate) {
			continue
		}

		prime, err := g.test.IsPrime(candidate, g.minProbability)
		if err != nil {
			return nil, fmt.Errorf("primegen: primality test: %w", err)
		}
		if prime {
			return candidate, nil
		}
	}
}

func (g *Generator) candidate() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), uint(g.bits))
	candidate, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("primegen: random candidate: %w", err)
	}

	candidate.SetBit(candidate, g.bits-1, 1)
	candidate.SetBit(candidate, g.bits-2, 1)
	candidate.SetBit(candidate, 0, 1)
	return candidate, nil
}

func hasSmallFactor(n *big.Int) bool {
	for _, prime := range smallPrimeValues {
		if new(big.Int).Mod(n, prime).Sign() == 0 {
			return true
		}
	}
	return false
}

var smallPrimeValues = func() []*big.Int {
	values := make([]*big.Int, len(smallPrimes))
	for i, prime := range smallPrimes {
		values[i] = big.NewInt(prime)
	}
	return values
}()

var smallPrimes = [...]int64{
	3, 5, 7, 11, 13, 17, 19, 23, 29, 31,
	37, 41, 43, 47, 53, 59, 61, 67, 71, 73,
	79, 83, 89, 97, 101, 103, 107, 109, 113, 127,
	131, 137, 139, 149, 151, 157, 163, 167, 173, 179,
	181, 191, 193, 197, 199, 211, 223, 227, 229, 233,
	239, 241, 251, 257, 263, 269, 271, 277, 281, 283,
	293, 307, 311, 313, 317, 331, 337, 347, 349, 353,
	359, 367, 373, 379, 383, 389, 397, 401, 409, 419,
	421, 431, 433, 439, 443, 449, 457, 461, 463, 467,
	479, 487, 491, 499, 503, 509, 521, 523, 541, 547,
	557, 563, 569, 571, 577, 587, 593, 599, 601, 607,
	613, 617, 619, 631, 641, 643, 647, 653, 659, 661,
	673, 677, 683, 691, 701, 709, 719, 727, 733, 739,
	743, 751, 757, 761, 769, 773, 787, 797, 809, 811,
	821, 823, 827, 829, 839, 853, 857, 859, 863, 877,
	881, 883, 887, 907, 911, 919, 929, 937, 941, 947,
	953, 967, 971, 977, 983, 991, 997,
}
