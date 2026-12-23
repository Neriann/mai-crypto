package gf256_test

import (
	"bytes"
	"math/rand"
	"testing"

	"coursework/internal/gf256"
)

func TestFactorKnownValues(t *testing.T) {
	s := gf256.Service{}
	tests := []struct {
		name string
		p    gf256.Polynomial
		want []gf256.Factor
	}{
		{
			name: "x^2+1",
			p:    gf256.Polynomial{0x05},
			want: []gf256.Factor{{Polynomial: gf256.Polynomial{0x03}, Multiplicity: 2}},
		},
		{
			name: "x^3+1",
			p:    gf256.Polynomial{0x09},
			want: []gf256.Factor{
				{Polynomial: gf256.Polynomial{0x03}, Multiplicity: 1},
				{Polynomial: gf256.Polynomial{0x07}, Multiplicity: 1},
			},
		},
		{
			name: "(x^3+1)^2",
			p:    gf256.Polynomial{0x41},
			want: []gf256.Factor{
				{Polynomial: gf256.Polynomial{0x03}, Multiplicity: 2},
				{Polynomial: gf256.Polynomial{0x07}, Multiplicity: 2},
			},
		},
		{
			name: "x",
			p:    gf256.Polynomial{0x02},
			want: []gf256.Factor{{Polynomial: gf256.Polynomial{0x02}, Multiplicity: 1}},
		},
		{
			name: "x+1",
			p:    gf256.Polynomial{0x03},
			want: []gf256.Factor{{Polynomial: gf256.Polynomial{0x03}, Multiplicity: 1}},
		},
		{
			name: "x^3",
			p:    gf256.Polynomial{0x08},
			want: []gf256.Factor{{Polynomial: gf256.Polynomial{0x02}, Multiplicity: 3}},
		},
		{
			name: "AES modulus polynomial",
			p:    gf256.ModulusPolynomial(0x1B),
			want: []gf256.Factor{{Polynomial: gf256.ModulusPolynomial(0x1B), Multiplicity: 1}},
		},
		{
			name: "x^8",
			p:    gf256.ModulusPolynomial(0x00),
			want: []gf256.Factor{{Polynomial: gf256.Polynomial{0x02}, Multiplicity: 8}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := s.Factor(tt.p)
			if err != nil {
				t.Fatalf("Factor(% X) returned error: %v", tt.p, err)
			}
			if !sameFactors(got, tt.want) {
				t.Fatalf("Factor(% X) = %s, want %s", tt.p, factorText(got), factorText(tt.want))
			}
			if !bytes.Equal(productFactors(got), trimPoly(tt.p)) {
				t.Fatalf("product of factors = % X, want % X", productFactors(got), tt.p)
			}
		})
	}
}

func TestFactorConstantAndZero(t *testing.T) {
	s := gf256.Service{}
	got, err := s.Factor(gf256.Polynomial{0x01})
	if err != nil {
		t.Fatalf("Factor(1) returned error: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("Factor(1) = %s, want an empty slice", factorText(got))
	}
	for _, zero := range []gf256.Polynomial{nil, {}, {0x00}, {0x00, 0x00}} {
		if _, err := s.Factor(zero); err == nil {
			t.Fatalf("Factor(% X) returned nil error, want an error", zero)
		}
	}
}

func TestFactorThreeDegree8Irreducibles(t *testing.T) {
	s := gf256.Service{}
	moduli := s.IrreduciblePolynomials()
	indices := []int{0, 7, 29}
	p := gf256.Polynomial{0x01}
	want := make([]gf256.Factor, 0, len(indices))
	for _, idx := range indices {
		factor := gf256.ModulusPolynomial(moduli[idx])
		p = refMul(p, factor)
		want = append(want, gf256.Factor{Polynomial: factor, Multiplicity: 1})
	}
	got, err := s.Factor(p)
	if err != nil {
		t.Fatalf("Factor(% X) returned error: %v", p, err)
	}
	if !sameFactors(got, want) {
		t.Fatalf("Factor = %s, want %s", factorText(got), factorText(want))
	}
	if len(got) != 3 {
		t.Fatalf("len(Factor) = %d, want 3", len(got))
	}
	for _, f := range got {
		if deg := polyDegree(f.Polynomial); deg != 8 {
			t.Fatalf("factor %s has degree %d, want 8", s.Format(f.Polynomial), deg)
		}
	}
}

func TestFactorMultiplicities(t *testing.T) {
	s := gf256.Service{}
	moduli := s.IrreduciblePolynomials()
	a := gf256.ModulusPolynomial(moduli[0])
	b := gf256.ModulusPolynomial(moduli[1])
	p := refMul(refPow(a, 2), refPow(b, 3))
	want := []gf256.Factor{
		{Polynomial: a, Multiplicity: 2},
		{Polynomial: b, Multiplicity: 3},
	}
	got, err := s.Factor(p)
	if err != nil {
		t.Fatalf("Factor(% X) returned error: %v", p, err)
	}
	if !sameFactors(got, want) {
		t.Fatalf("Factor = %s, want %s", factorText(got), factorText(want))
	}
	if !bytes.Equal(productFactors(got), trimPoly(p)) {
		t.Fatalf("product of factors = % X, want % X", productFactors(got), p)
	}
}

func TestFactorSortOrder(t *testing.T) {
	s := gf256.Service{}
	moduli := s.IrreduciblePolynomials()
	x := gf256.Polynomial{0x02}
	xPlusOne := gf256.Polynomial{0x03}
	degree8 := gf256.ModulusPolynomial(moduli[2])
	p := refMul(refMul(refPow(x, 2), xPlusOne), refPow(degree8, 3))
	want := []gf256.Factor{
		{Polynomial: x, Multiplicity: 2},
		{Polynomial: xPlusOne, Multiplicity: 1},
		{Polynomial: degree8, Multiplicity: 3},
	}
	got, err := s.Factor(p)
	if err != nil {
		t.Fatalf("Factor(% X) returned error: %v", p, err)
	}
	if !sameFactors(got, want) {
		t.Fatalf("Factor = %s, want %s", factorText(got), factorText(want))
	}
	checkFactorOrder(t, got)
}

func TestFactorAllDegree8Irreducibles(t *testing.T) {
	s := gf256.Service{}
	moduli := s.IrreduciblePolynomials()
	p := gf256.Polynomial{0x01}
	want := make([]gf256.Factor, 0, len(moduli))
	for _, m := range moduli {
		factor := gf256.ModulusPolynomial(m)
		p = refMul(p, factor)
		want = append(want, gf256.Factor{Polynomial: factor, Multiplicity: 1})
	}
	if deg := polyDegree(p); deg != 240 {
		t.Fatalf("degree of the product = %d, want 240", deg)
	}
	got, err := s.Factor(p)
	if err != nil {
		t.Fatalf("Factor(degree-240 product) returned error: %v", err)
	}
	if len(got) != 30 {
		t.Fatalf("len(Factor) = %d, want 30", len(got))
	}
	if !sameFactors(got, want) {
		t.Fatalf("Factor = %s, want %s", factorText(got), factorText(want))
	}
	if !bytes.Equal(productFactors(got), trimPoly(p)) {
		t.Fatalf("reconstructed product does not match the input")
	}
	for _, f := range got {
		if deg := polyDegree(f.Polynomial); deg != 8 || f.Multiplicity != 1 {
			t.Fatalf("factor %s has degree %d and multiplicity %d, want degree 8 and multiplicity 1",
				s.Format(f.Polynomial), deg, f.Multiplicity)
		}
	}
}

func TestFactorRandomProducts(t *testing.T) {
	s := gf256.Service{}
	rng := rand.New(rand.NewSource(20261201))
	pool := []gf256.Polynomial{
		{0x02}, // x
		{0x03}, // x + 1
		{0x07}, // x^2 + x + 1
	}
	for _, m := range s.IrreduciblePolynomials() {
		pool = append(pool, gf256.ModulusPolynomial(m))
	}
	for trial := 0; trial < 15; trial++ {
		n := 1 + rng.Intn(6)
		perm := rng.Perm(len(pool))
		p := gf256.Polynomial{0x01}
		expected := make([]gf256.Factor, 0, n)
		for i := 0; i < n; i++ {
			factor := pool[perm[i]]
			multiplicity := 1 + rng.Intn(3)
			p = refMul(p, refPow(factor, multiplicity))
			expected = append(expected, gf256.Factor{
				Polynomial:   factor,
				Multiplicity: multiplicity,
			})
		}
		got, err := s.Factor(p)
		if err != nil {
			t.Fatalf("trial %d: Factor(% X) returned error: %v", trial, p, err)
		}
		if !bytes.Equal(productFactors(got), trimPoly(p)) {
			t.Fatalf("trial %d: reconstructed product = % X, want % X",
				trial, productFactors(got), p)
		}
		gotMultiplicities := factorMap(got)
		wantMultiplicities := factorMap(expected)
		if len(gotMultiplicities) != len(wantMultiplicities) {
			t.Fatalf("trial %d: Factor = %s, want factors of %s",
				trial, factorText(got), factorText(expected))
		}
		for key, want := range wantMultiplicities {
			if gotMultiplicities[key] != want {
				t.Fatalf("trial %d: multiplicity of %s = %d, want %d",
					trial, key, gotMultiplicities[key], want)
			}
		}
		for _, f := range got {
			if !s.IsIrreduciblePolynomial(f.Polynomial) {
				t.Fatalf("trial %d: Factor returned reducible polynomial %s",
					trial, s.Format(f.Polynomial))
			}
		}
		checkFactorOrder(t, got)
	}
}

// TestFactorRandomPolynomials exercises the square-free decomposition and
// Berlekamp splitting on arbitrary polynomials, perfect squares and
// polynomials with forced repeated factors.
func TestFactorRandomPolynomials(t *testing.T) {
	s := gf256.Service{}
	rng := rand.New(rand.NewSource(424242))
	x := gf256.Polynomial{0x02}
	xPlusOne := gf256.Polynomial{0x03}
	for trial := 0; trial < 60; trial++ {
		var p gf256.Polynomial
		switch trial % 4 {
		case 0:
			p = randomTestPoly(rng, 8)
		case 1:
			q := randomTestPoly(rng, 4)
			if len(q) == 0 {
				q = gf256.Polynomial{0x01}
			}
			p = refMul(q, q)
		case 2:
			a := randomTestPoly(rng, 3)
			b := randomTestPoly(rng, 3)
			if len(a) == 0 {
				a = x
			}
			if len(b) == 0 {
				b = xPlusOne
			}
			p = refMul(refPow(a, 3), refPow(b, 2))
		case 3:
			base := randomTestPoly(rng, 6)
			if len(base) == 0 {
				base = gf256.Polynomial{0x01}
			}
			p = refMul(base, refMul(refPow(x, 2), refPow(xPlusOne, 3)))
		}
		if len(p) == 0 {
			p = gf256.Polynomial{0x01}
		}
		got, err := s.Factor(p)
		if err != nil {
			t.Fatalf("trial %d: Factor(% X) returned error: %v", trial, p, err)
		}
		if !bytes.Equal(productFactors(got), trimPoly(p)) {
			t.Fatalf("trial %d: reconstructed product = % X, want % X",
				trial, productFactors(got), p)
		}
		for _, f := range got {
			if f.Multiplicity < 1 {
				t.Fatalf("trial %d: factor %s has multiplicity %d",
					trial, s.Format(f.Polynomial), f.Multiplicity)
			}
			if !s.IsIrreduciblePolynomial(f.Polynomial) {
				t.Fatalf("trial %d: Factor returned reducible factor %s",
					trial, s.Format(f.Polynomial))
			}
		}
		checkFactorOrder(t, got)
	}
	for trial := 0; trial < 10; trial++ {
		q := randomTestPoly(rng, 5)
		if len(q) == 0 {
			q = gf256.Polynomial{0x01}
		}
		p := refMul(q, q)
		gotP, err := s.Factor(p)
		if err != nil {
			t.Fatalf("square trial %d: Factor(% X) returned error: %v", trial, p, err)
		}
		gotQ, err := s.Factor(q)
		if err != nil {
			t.Fatalf("square trial %d: Factor(% X) returned error: %v", trial, q, err)
		}
		multiplicitiesP := factorMap(gotP)
		multiplicitiesQ := factorMap(gotQ)
		if len(multiplicitiesP) != len(multiplicitiesQ) {
			t.Fatalf("square trial %d: Factor(% X) = %s, but Factor(% X) = %s",
				trial, p, factorText(gotP), q, factorText(gotQ))
		}
		for key, want := range multiplicitiesQ {
			if multiplicitiesP[key] != 2*want {
				t.Fatalf("square trial %d: multiplicity of %s in Factor(% X) = %d, want %d",
					trial, key, p, multiplicitiesP[key], 2*want)
			}
		}
	}
}

// checkFactorOrder verifies that factors are sorted by degree and then by
// value.
func checkFactorOrder(t *testing.T, factors []gf256.Factor) {
	t.Helper()
	for i := 1; i < len(factors); i++ {
		prev, cur := factors[i-1].Polynomial, factors[i].Polynomial
		dp, dc := polyDegree(prev), polyDegree(cur)
		if dp > dc {
			t.Fatalf("factors are not sorted by degree: %s before %s",
				gf256.Service{}.Format(prev), gf256.Service{}.Format(cur))
		}
		if dp == dc && compareRef(prev, cur) >= 0 {
			t.Fatalf("factors of equal degree are not sorted by value: %s before %s",
				gf256.Service{}.Format(prev), gf256.Service{}.Format(cur))
		}
	}
}

// compareRef compares the integer values of two polynomials.
func compareRef(a, b gf256.Polynomial) int {
	a, b = trimPoly(a), trimPoly(b)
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
