package gf256_test

import (
	"bytes"
	"fmt"
	"math/rand"

	"coursework/internal/gf256"
)

// randomTestPoly returns a random normalized polynomial of at most maxBytes
// bytes.
func randomTestPoly(rng *rand.Rand, maxBytes int) gf256.Polynomial {
	p := make(gf256.Polynomial, rng.Intn(maxBytes+1))
	if _, err := rng.Read(p); err != nil {
		panic(err)
	}
	return trimPoly(p)
}

// trimPoly removes trailing zero bytes from a polynomial.
func trimPoly(p gf256.Polynomial) gf256.Polynomial {
	n := len(p)
	for n > 0 && p[n-1] == 0 {
		n--
	}
	return p[:n]
}

// polyDegree returns the degree of p using an independent bit count.
func polyDegree(p gf256.Polynomial) int {
	p = trimPoly(p)
	if len(p) == 0 {
		return -1
	}
	d := 8 * (len(p) - 1)
	b := p[len(p)-1]
	for b >>= 1; b != 0; b >>= 1 {
		d++
	}
	return d
}

// refMul multiplies two polynomials with an independent bit-by-bit
// reference implementation.
func refMul(a, b gf256.Polynomial) gf256.Polynomial {
	a, b = trimPoly(a), trimPoly(b)
	r := make(gf256.Polynomial, len(a)+len(b))
	for i := 0; i < 8*len(a); i++ {
		if a[i/8]>>uint(i%8)&1 == 0 {
			continue
		}
		for j := 0; j < 8*len(b); j++ {
			if b[j/8]>>uint(j%8)&1 == 0 {
				continue
			}
			k := i + j
			r[k/8] ^= 1 << uint(k%8)
		}
	}
	return trimPoly(r)
}

// refPow computes a^e by binary exponentiation.
func refPow(a gf256.Polynomial, e int) gf256.Polynomial {
	result := gf256.Polynomial{0x01}
	base := trimPoly(a)
	for e > 0 {
		if e&1 != 0 {
			result = refMul(result, base)
		}
		base = refMul(base, base)
		e >>= 1
	}
	return result
}

// productFactors multiplies the given factors raised to their multiplicities.
func productFactors(factors []gf256.Factor) gf256.Polynomial {
	p := gf256.Polynomial{0x01}
	for _, f := range factors {
		p = refMul(p, refPow(f.Polynomial, f.Multiplicity))
	}
	return p
}

// sameFactors reports whether two factor lists are equal and in the same
// order.
func sameFactors(got, want []gf256.Factor) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i].Multiplicity != want[i].Multiplicity {
			return false
		}
		if !bytes.Equal(trimPoly(got[i].Polynomial), trimPoly(want[i].Polynomial)) {
			return false
		}
	}
	return true
}

// factorText renders factors for test failure messages.
func factorText(factors []gf256.Factor) string {
	s := gf256.Service{}
	parts := make([]string, len(factors))
	for i, f := range factors {
		parts[i] = fmt.Sprintf("(%s)^%d", s.Format(f.Polynomial), f.Multiplicity)
	}
	return fmt.Sprint(parts)
}

// factorMap returns multiplicities keyed by the formatted polynomial.
func factorMap(factors []gf256.Factor) map[string]int {
	s := gf256.Service{}
	m := make(map[string]int, len(factors))
	for _, f := range factors {
		m[s.Format(f.Polynomial)] += f.Multiplicity
	}
	return m
}
