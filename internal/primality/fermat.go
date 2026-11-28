package primality

import (
	"crypto_lab2/internal/numbertheory"
	"fmt"
	"math/big"
)

// Fermat implements the Fermat probable-prime test. One round checks
// a^(n-1) = 1 (mod n) for a random base a.
type Fermat struct {
	*Base
}

var _ Test = (*Fermat)(nil)

// NewFermat creates the Fermat test on top of the number-theory service.
func NewFermat(service *numbertheory.Service) (*Fermat, error) {
	if service == nil {
		return nil, fmt.Errorf("primality: Fermat requires a number-theory service")
	}

	base, err := NewBase("Fermat", 0.5, func(n *big.Int) (bool, error) {
		a, err := randomBase(n)
		if err != nil {
			return false, err
		}

		exponent := new(big.Int).Sub(n, big.NewInt(1))
		value, err := service.ModPow(a, exponent, n)
		if err != nil {
			return false, err
		}
		return value.Cmp(big.NewInt(1)) == 0, nil
	})
	if err != nil {
		return nil, err
	}
	return &Fermat{Base: base}, nil
}
