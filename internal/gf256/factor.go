package gf256

import (
	"fmt"
	"sort"
)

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
	var out []Factor
	for _, part := range s.squareFreeParts(p) {
		for _, irr := range s.splitSquareFreePart(part.Polynomial) {
			out = appendFactor(out, irr, part.Multiplicity)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		di, dj := degreeOf(out[i].Polynomial), degreeOf(out[j].Polynomial)
		if di != dj {
			return di < dj
		}
		return comparePoly(out[i].Polynomial, out[j].Polynomial) < 0
	})
	return out, nil
}

// squareFreeParts decomposes p into square-free products with multiplicities
// whose product is p. Every returned Polynomial is square-free but the
// parts are not necessarily pairwise coprime; callers split them into
// irreducibles and merge the results.
//
// The decomposition uses the formal derivative. In characteristic two the
// derivative of every square vanishes, so a zero derivative means that p is
// a perfect square; halving it and doubling the multiplicities recurses on
// the square root. Otherwise g = gcd(p, p') collects every even-multiplicity
// factor and one copy fewer of every odd-multiplicity factor, so that
// p/g is the square-free product of all factors with odd multiplicity.
func (s Service) squareFreeParts(p Polynomial) []Factor {
	p = normalize(p)
	if degreeOf(p) <= 0 {
		return nil
	}
	d := polyDerivative(p)
	if len(d) == 0 {
		parts := s.squareFreeParts(polySqrt(p))
		for i := range parts {
			parts[i].Multiplicity *= 2
		}
		return parts
	}
	g := polyGCD(p, d)
	w, _ := polyDivMod(p, g)
	parts := s.squareFreeParts(g)
	for _, irr := range s.splitSquareFreePart(w) {
		parts = appendFactor(parts, irr, 1)
	}
	return parts
}

// splitSquareFreePart factors the square-free polynomial p into monic
// irreducible polynomials.
//
// It computes a kernel element b of Berlekamp's matrix with b*b == b modulo
// p. A nonconstant such element takes different values on different
// irreducible factors of p, so gcd(p, b) is a proper factor and the process
// recurses on both parts. If the kernel contains only constants then p is
// irreducible.
func (s Service) splitSquareFreePart(p Polynomial) []Polynomial {
	n := degreeOf(p)
	if n < 1 {
		return nil
	}
	if n == 1 {
		return []Polynomial{clonePoly(p)}
	}
	var split Polynomial
	for _, b := range s.berlekampKernel(p) {
		if degreeOf(b) > 0 {
			split = b
			break
		}
	}
	if split == nil {
		return []Polynomial{clonePoly(p)}
	}
	g := polyGCD(p, split)
	dg := degreeOf(g)
	if dg <= 0 || dg >= n {
		return []Polynomial{clonePoly(p)}
	}
	q, _ := polyDivMod(p, g)
	out := s.splitSquareFreePart(g)
	out = append(out, s.splitSquareFreePart(q)...)
	return out
}

// berlekampKernel computes a basis over GF(2) of the kernel of B - I, where
// B is the Berlekamp matrix of p. The kernel consists of the polynomials b
// with b*b == b modulo p; its dimension equals the number of distinct
// irreducible factors of p.
func (s Service) berlekampKernel(p Polynomial) []Polynomial {
	n := degreeOf(p)
	words := (n + 63) / 64
	rows := make([][]uint64, n)
	for i := range rows {
		rows[i] = make([]uint64, words)
	}
	// Rows j of B hold the coefficients of x^(2j) modulo p; subtracting the
	// identity gives B - I, whose nullspace is the required kernel.
	xSquared := polyMod(polySquare(Polynomial{0x02}), p)
	r := Polynomial{0x01} // x^0
	for i := 0; i < n; i++ {
		if i > 0 {
			r = polyMod(polyMul(r, xSquared), p)
		}
		for byteIdx, v := range r {
			for bit := 0; bit < 8; bit++ {
				if v>>uint(bit)&1 == 0 {
					continue
				}
				j := 8*byteIdx + bit
				if j >= n {
					continue
				}
				rows[j][i/64] ^= 1 << uint(i%64)
			}
		}
		rows[i][i/64] ^= 1 << uint(i%64)
	}
	return nullspace(rows, n, words)
}

// nullspace returns a basis of the kernel of the n by n matrix over GF(2)
// whose rows are packed little-endian into words. The input rows are
// overwritten.
func nullspace(rows [][]uint64, n, words int) []Polynomial {
	m := len(rows)
	pivots := make([]int, 0, n)
	row := 0
	for col := 0; col < n && row < m; col++ {
		w, mask := col/64, uint64(1)<<uint(col%64)
		pivot := -1
		for i := row; i < m; i++ {
			if rows[i][w]&mask != 0 {
				pivot = i
				break
			}
		}
		if pivot < 0 {
			continue
		}
		rows[row], rows[pivot] = rows[pivot], rows[row]
		for i := 0; i < m; i++ {
			if i == row || rows[i][w]&mask == 0 {
				continue
			}
			for k := range rows[i] {
				rows[i][k] ^= rows[row][k]
			}
		}
		pivots = append(pivots, col)
		row++
	}
	isPivot := make([]bool, n)
	for _, col := range pivots {
		isPivot[col] = true
	}
	basis := make([]Polynomial, 0, n-len(pivots))
	for free := 0; free < n; free++ {
		if isPivot[free] {
			continue
		}
		vec := make([]uint64, words)
		vec[free/64] |= 1 << uint(free%64)
		for j, pivotCol := range pivots {
			if rows[j][free/64]&(1<<uint(free%64)) != 0 {
				vec[pivotCol/64] |= 1 << uint(pivotCol%64)
			}
		}
		basis = append(basis, polyFromBitset(vec, n))
	}
	return basis
}

// polyFromBitset converts the first n bits of vec into a Polynomial.
func polyFromBitset(vec []uint64, n int) Polynomial {
	p := make(Polynomial, (n+7)/8)
	for wi, w := range vec {
		for bit := 0; bit < 64; bit++ {
			if w>>uint(bit)&1 == 0 {
				continue
			}
			idx := 64*wi + bit
			if idx >= n {
				continue
			}
			p[idx/8] |= 1 << uint(idx%8)
		}
	}
	return normalize(p)
}

// appendFactor adds the irreducible polynomial p with the given multiplicity
// to factors, merging it into an equal existing entry.
func appendFactor(factors []Factor, p Polynomial, multiplicity int) []Factor {
	for i := range factors {
		if equalPoly(factors[i].Polynomial, p) {
			factors[i].Multiplicity += multiplicity
			return factors
		}
	}
	return append(factors, Factor{Polynomial: clonePoly(p), Multiplicity: multiplicity})
}

// comparePoly orders polynomials by their integer value with the most
// significant byte first and returns -1, 0 or 1.
func comparePoly(a, b Polynomial) int {
	a, b = normalize(a), normalize(b)
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	for i := len(a) - 1; i >= 0; i-- {
		if a[i] == b[i] {
			continue
		}
		if a[i] < b[i] {
			return -1
		}
		return 1
	}
	return 0
}
