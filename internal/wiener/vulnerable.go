package wiener

import (
	"crypto/rand"
	"crypto_lab2/internal/numbertheory"
	"crypto_lab2/internal/primegen"
	"crypto_lab2/internal/rsa"
	"fmt"
	"math"
	"math/big"
)

// VulnerableKeyGenerator produces RSA keys whose private exponent is small
// enough for Wiener's attack: d < (1/3)*n^(1/4).
type VulnerableKeyGenerator struct {
	primeBits      int
	minProbability float64
	primes         *primegen.Generator
	numbers        *numbertheory.Service
}

// NewVulnerableKeyGenerator creates a generator of Wiener-vulnerable key
// pairs. The arguments mirror the secure RSA key-generator constructor.
func NewVulnerableKeyGenerator(
	test rsa.PrimalityTest,
	minProbability float64,
	primeBits int,
) (*VulnerableKeyGenerator, error) {
	if primeBits < rsa.MinPrimeBits {
		return nil, fmt.Errorf("wiener: prime bit length %d is too small, need at least %d", primeBits, rsa.MinPrimeBits)
	}
	if math.IsNaN(minProbability) || minProbability < 0.5 || minProbability >= 1 {
		return nil, fmt.Errorf("wiener: minimum probability %v must be in [0.5, 1)", minProbability)
	}

	numbers := numbertheory.NewService()
	selected, err := test.NewTest(numbers)
	if err != nil {
		return nil, err
	}
	primes, err := primegen.New(selected, primeBits, minProbability)
	if err != nil {
		return nil, err
	}

	return &VulnerableKeyGenerator{
		primeBits:      primeBits,
		minProbability: minProbability,
		primes:         primes,
		numbers:        numbers,
	}, nil
}

// PrimeBits returns the bit length of generated primes.
func (g *VulnerableKeyGenerator) PrimeBits() int {
	return g.primeBits
}

// MinProbability returns the configured primality confidence.
func (g *VulnerableKeyGenerator) MinProbability() float64 {
	return g.minProbability
}

// GenerateKeyPair creates a fresh key pair that is vulnerable to Wiener's
// attack by construction.
func (g *VulnerableKeyGenerator) GenerateKeyPair() (*rsa.PrivateKey, error) {
	for {
		p, err := g.primes.Next()
		if err != nil {
			return nil, err
		}
		q, err := g.primes.Next()
		if err != nil {
			return nil, err
		}
		if p.Cmp(q) == 0 {
			continue
		}

		n := new(big.Int).Mul(p, q)
		phi := new(big.Int).Mul(
			new(big.Int).Sub(p, big.NewInt(1)),
			new(big.Int).Sub(q, big.NewInt(1)),
		)

		// Wiener's theorem uses d < n^(1/4)/3. Staying strictly below this
		// limit guarantees that d appears among the convergents of e/n.
		limit := attackBound(n)
		if limit.Cmp(big.NewInt(3)) <= 0 {
			continue
		}

		for attempt := 0; attempt < 32; attempt++ {
			d, err := randomSmallExponent(limit)
			if err != nil {
				return nil, err
			}

			e, err := g.numbers.ModInverse(d, phi)
			if err != nil {
				continue
			}
			if e.Cmp(big.NewInt(1)) <= 0 || e.Cmp(n) >= 0 {
				continue
			}

			return &rsa.PrivateKey{
				PublicKey: rsa.PublicKey{N: n, E: e},
				D:         d,
				P:         p,
				Q:         q,
			}, nil
		}
	}
}

func randomSmallExponent(limit *big.Int) (*big.Int, error) {
	width := new(big.Int).Sub(limit, big.NewInt(3))
	if width.Sign() <= 0 {
		return nil, fmt.Errorf("wiener: attack-bound range is empty")
	}

	for {
		d, err := rand.Int(rand.Reader, width)
		if err != nil {
			return nil, fmt.Errorf("wiener: random exponent: %w", err)
		}
		d.Add(d, big.NewInt(3))
		d.SetBit(d, 0, 1)
		if d.Cmp(limit) < 0 {
			return d, nil
		}
	}
}

// attackBound returns floor(n^(1/4))/3, the upper bound of Wiener's theorem.
func attackBound(n *big.Int) *big.Int {
	root := new(big.Int).Sqrt(new(big.Int).Sqrt(n))
	return root.Quo(root, big.NewInt(3))
}
