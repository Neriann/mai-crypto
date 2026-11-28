package rsa

import (
	"crypto_lab2/internal/numbertheory"
	"crypto_lab2/internal/primality"
	"crypto_lab2/internal/primegen"
	"fmt"
	"math"
	"math/big"
)

// PublicExponent is the standard RSA public exponent.
const PublicExponent = 65537

// MinPrimeBits is the smallest supported bit length of a generated prime. It
// keeps the modulus large enough for PKCS#1 v1.5 message blocks.
const MinPrimeBits = 64

// KeyGenerator is the nested service that generates RSA key pairs. It owns the
// selected probabilistic test and can be used to generate any number of pairs.
type KeyGenerator struct {
	test           primality.Test
	primeBits      int
	minProbability float64
	primes         *primegen.Generator
	numbers        *numbertheory.Service
}

// NewKeyGenerator creates the nested key-generation service. The three
// arguments are delegated unchanged from NewService: the test selection, the
// minimum primality probability in [0.5, 1) and the bit length of each
// generated prime candidate.
func NewKeyGenerator(test PrimalityTest, minProbability float64, primeBits int) (*KeyGenerator, error) {
	if primeBits < MinPrimeBits {
		return nil, fmt.Errorf("rsa: prime bit length %d is too small, need at least %d", primeBits, MinPrimeBits)
	}
	if math.IsNaN(minProbability) || minProbability < 0.5 || minProbability >= 1 {
		return nil, fmt.Errorf("rsa: minimum probability %v must be in [0.5, 1)", minProbability)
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

	return &KeyGenerator{
		test:           selected,
		primeBits:      primeBits,
		minProbability: minProbability,
		primes:         primes,
		numbers:        numbers,
	}, nil
}

// TestName returns the selected primality test.
func (g *KeyGenerator) TestName() string {
	return g.test.Name()
}

// MinProbability returns the configured confidence.
func (g *KeyGenerator) MinProbability() float64 {
	return g.minProbability
}

// PrimeBits returns the bit length of generated primes.
func (g *KeyGenerator) PrimeBits() int {
	return g.primeBits
}

// GenerateKeyPair generates a fresh RSA key pair. It can be called repeatedly;
// every call produces independent primes.
//
// Two attacks are explicitly made inapplicable:
//   - Fermat's factorization attack: |p-q| is kept above 2^(primeBits/2).
//   - Wiener's attack: d is kept above 3*n^(1/4), which is stronger than the
//     Wiener bound d < n^(1/4)/3.
func (g *KeyGenerator) GenerateKeyPair() (*PrivateKey, error) {
	e := big.NewInt(PublicExponent)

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

		distance := new(big.Int).Sub(p, q)
		distance.Abs(distance)
		if distance.Cmp(fermatSafeDistance(g.primeBits)) <= 0 {
			continue
		}

		n := new(big.Int).Mul(p, q)
		phi := new(big.Int).Mul(
			new(big.Int).Sub(p, big.NewInt(1)),
			new(big.Int).Sub(q, big.NewInt(1)),
		)

		d, err := g.numbers.ModInverse(e, phi)
		if err != nil {
			// e shares a factor with phi(p*q); draw another prime pair.
			continue
		}
		if d.Cmp(wienerSafeBound(n)) <= 0 {
			continue
		}

		return &PrivateKey{
			PublicKey: PublicKey{N: n, E: new(big.Int).Set(e)},
			D:         d,
			P:         p,
			Q:         q,
		}, nil
	}
}

func fermatSafeDistance(primeBits int) *big.Int {
	return new(big.Int).Lsh(big.NewInt(1), uint(primeBits/2))
}

// wienerSafeBound returns 3*n^(1/4). A private exponent above this bound is
// outside Wiener's sufficient attack range d < n^(1/4)/3.
func wienerSafeBound(n *big.Int) *big.Int {
	root := new(big.Int).Sqrt(new(big.Int).Sqrt(n))
	return new(big.Int).Mul(root, big.NewInt(3))
}
