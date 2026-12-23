package numbertheory

import (
	"fmt"
	"math/big"
)

// millerRabinBases are the first prime bases used by IsPrime. Testing the
// first twelve bases is deterministic for every n < 318,665,857,834,031,151,
// 167,461, which is far above 2^64; for larger integers the test is the usual
// probabilistic Miller-Rabin test. The set is fixed so that results are
// reproducible between runs.
var millerRabinBases = []int64{2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53}

// IsPrime reports whether n is prime according to the Miller-Rabin test with
// the first rounds bases from millerRabinBases.
//
// The argument must be positive. rounds must be between 1 and
// len(millerRabinBases); at least 12 rounds make the answer deterministic for
// all 64-bit integers, while for larger integers each additional prime base
// lowers the probability that a composite number passes the test.
func (s *Service) IsPrime(n *big.Int, rounds int) (bool, error) {
	if n == nil {
		return false, fmt.Errorf("numbertheory: primality argument must not be nil")
	}
	if n.Sign() <= 0 {
		return false, fmt.Errorf("numbertheory: primality argument %s must be positive", n)
	}
	if rounds < 1 || rounds > len(millerRabinBases) {
		return false, fmt.Errorf("numbertheory: primality rounds %d must be between 1 and %d",
			rounds, len(millerRabinBases))
	}

	// Trivial cases and the small odd primes are answered directly.
	switch {
	case n.Cmp(one) == 0:
		return false, nil
	case n.Cmp(two) == 0:
		return true, nil
	case n.Bit(0) == 0:
		return false, nil
	}
	for _, prime := range millerRabinBases {
		candidate := big.NewInt(prime)
		if n.Cmp(candidate) == 0 {
			return true, nil
		}
	}

	// Write n - 1 = 2^s * d with d odd.
	nMinusOne := new(big.Int).Sub(n, one)
	d := new(big.Int).Set(nMinusOne)
	twos := 0
	for d.Bit(0) == 0 {
		d.Rsh(d, 1)
		twos++
	}

	modulus := new(big.Int).Set(n)
	for round := 0; round < rounds; round++ {
		base := big.NewInt(millerRabinBases[round])
		if new(big.Int).Mod(base, n).Sign() == 0 {
			continue
		}

		witness, err := s.ModPow(base, d, modulus)
		if err != nil {
			return false, err
		}
		if witness.Cmp(one) == 0 || witness.Cmp(nMinusOne) == 0 {
			continue
		}

		passed := false
		for r := 1; r < twos; r++ {
			witness.Mul(witness, witness)
			witness.Mod(witness, modulus)
			if witness.Cmp(nMinusOne) == 0 {
				passed = true
				break
			}
			if witness.Cmp(one) == 0 {
				break
			}
		}
		if !passed {
			return false, nil
		}
	}
	return true, nil
}
