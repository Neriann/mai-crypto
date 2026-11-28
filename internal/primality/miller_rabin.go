package primality

import (
	"crypto_lab2/internal/numbertheory"
	"fmt"
	"math/big"
)

// MillerRabin implements the Miller-Rabin probable-prime test. One round
// writes n-1 = 2^s * d and checks the strong probable-prime conditions for a
// random base a.
type MillerRabin struct {
	*Base
}

var _ Test = (*MillerRabin)(nil)

// NewMillerRabin creates the Miller-Rabin test on top of the number-theory
// service.
func NewMillerRabin(service *numbertheory.Service) (*MillerRabin, error) {
	if service == nil {
		return nil, fmt.Errorf("primality: Miller-Rabin requires a number-theory service")
	}

	base, err := NewBase("Miller-Rabin", 0.25, func(n *big.Int) (bool, error) {
		d := new(big.Int).Sub(n, big.NewInt(1))
		s := 0
		for d.Bit(0) == 0 {
			d.Rsh(d, 1)
			s++
		}

		a, err := randomBase(n)
		if err != nil {
			return false, err
		}

		x, err := service.ModPow(a, d, n)
		if err != nil {
			return false, err
		}

		minusOne := new(big.Int).Sub(n, big.NewInt(1))
		if x.Cmp(big.NewInt(1)) == 0 || x.Cmp(minusOne) == 0 {
			return true, nil
		}

		for i := 1; i < s; i++ {
			x.Mul(x, x)
			x.Mod(x, n)
			if x.Cmp(minusOne) == 0 {
				return true, nil
			}
			if x.Cmp(big.NewInt(1)) == 0 {
				return false, nil
			}
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	return &MillerRabin{Base: base}, nil
}
