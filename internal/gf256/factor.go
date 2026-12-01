package gf256

import "fmt"

// Factor factors the binary polynomial p into monic irreducible factors
// over GF(2), merging equal factors and reporting their multiplicities.
//
// The factors are sorted by degree and then by their value, so the result is
// deterministic. The zero polynomial has no factorization and yields an
// error; a nonzero constant is a unit and yields an empty slice.
func (s Service) Factor(p Polynomial) ([]Factor, error) {
	p = normalize(p)
	if len(p) == 0 {
		return nil, fmt.Errorf("gf256: zero polynomial has no factorization")
	}
	if degreeOf(p) == 0 {
		return []Factor{}, nil
	}

	// Over GF(2), a polynomial is a square if only even powers occur.
	if isSquare(p) {
		factors, err := s.Factor(polySqrt(p))
		for i := range factors {
			factors[i].Multiplicity *= 2
		}
		return factors, err
	}

	var out []Factor
	for d := 1; d <= degreeOf(p)/2; d++ {
		divisor := newTrialDivisor(d)
		for d <= degreeOf(p)/2 {
			// Every factor of lower degree has already been removed,
			// so a divisor with zero remainder is irreducible.
			multiplicity := 0
			for degreeOf(p) >= d {
				q, r := polyDivMod(p, divisor)
				if len(r) != 0 {
					break
				}
				p = q
				multiplicity++
			}
			if multiplicity > 0 {
				out = append(out, Factor{Polynomial: clonePoly(divisor), Multiplicity: multiplicity})
			}
			if !nextTrialDivisor(divisor, d) {
				break
			}
		}
	}
	// A reducible remainder would have a factor of at most half its degree.
	if degreeOf(p) > 0 {
		out = append(out, Factor{Polynomial: clonePoly(p), Multiplicity: 1})
	}
	return out, nil
}

// isSquare reports whether p is a perfect square over GF(2).
func isSquare(p Polynomial) bool {
	for _, coefficients := range p {
		if coefficients&0xAA != 0 {
			return false
		}
	}
	return true
}
