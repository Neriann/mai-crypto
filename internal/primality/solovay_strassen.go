package primality

import (
	"crypto_lab2/internal/numbertheory"
	"fmt"
	"math/big"
)

// SolovayStrassen implements the Solovay-Strassen probable-prime test. One
// round compares the Jacobi symbol (a/n) with a^((n-1)/2) mod n.
type SolovayStrassen struct {
	*Base
}

var _ Test = (*SolovayStrassen)(nil)

// NewSolovayStrassen creates the Solovay-Strassen test on top of the
// number-theory service.
func NewSolovayStrassen(service *numbertheory.Service) (*SolovayStrassen, error) {
	if service == nil {
		return nil, fmt.Errorf("primality: Solovay-Strassen requires a number-theory service")
	}

	base, err := NewBase("Solovay-Strassen", 0.5, func(n *big.Int) (bool, error) {
		a, err := randomBase(n)
		if err != nil {
			return false, err
		}

		symbol, err := service.Jacobi(a, n)
		if err != nil {
			return false, err
		}
		if symbol == 0 {
			return false, nil
		}

		exponent := new(big.Int).Rsh(new(big.Int).Sub(n, big.NewInt(1)), 1)
		value, err := service.ModPow(a, exponent, n)
		if err != nil {
			return false, err
		}

		expected := big.NewInt(int64(symbol))
		if symbol < 0 {
			expected.Add(n, expected)
		}
		return value.Cmp(expected) == 0, nil
	})
	if err != nil {
		return nil, err
	}
	return &SolovayStrassen{Base: base}, nil
}
