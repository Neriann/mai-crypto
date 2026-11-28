package rsa

import (
	"crypto_lab2/internal/numbertheory"
	"crypto_lab2/internal/primality"
	"fmt"
	"math/big"
)

// PrimalityTest selects the probabilistic test used while generating primes.
// The enumeration belongs to the RSA service, as required by the key-generator
// contract.
type PrimalityTest int

const (
	Fermat PrimalityTest = iota
	SolovayStrassen
	MillerRabin
)

// String returns the human-readable test name.
func (t PrimalityTest) String() string {
	switch t {
	case Fermat:
		return "Fermat"
	case SolovayStrassen:
		return "Solovay-Strassen"
	case MillerRabin:
		return "Miller-Rabin"
	default:
		return "unknown"
	}
}

// NewTest constructs the selected primality test on top of the number-theory
// service.
func (t PrimalityTest) NewTest(service *numbertheory.Service) (primality.Test, error) {
	if service == nil {
		return nil, fmt.Errorf("rsa: number-theory service must not be nil")
	}

	switch t {
	case Fermat:
		return primality.NewFermat(service)
	case SolovayStrassen:
		return primality.NewSolovayStrassen(service)
	case MillerRabin:
		return primality.NewMillerRabin(service)
	default:
		return nil, fmt.Errorf("rsa: unknown primality test %d", int(t))
	}
}

// PublicKey is the RSA public key (n, e).
type PublicKey struct {
	N *big.Int
	E *big.Int
}

// PrivateKey is the RSA private key (n, e, d) together with the two primes
// used during key generation.
type PrivateKey struct {
	PublicKey
	D *big.Int
	P *big.Int
	Q *big.Int
}

// Size returns the length of the RSA modulus in bytes (the size of one cipher
// block).
func (k *PublicKey) Size() int {
	if k == nil || k.N == nil {
		return 0
	}
	return (k.N.BitLen() + 7) / 8
}
