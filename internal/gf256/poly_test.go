package gf256

import (
	"math/rand"
	"testing"
)

// randomPoly returns a random normalized polynomial of at most maxBytes
// bytes.
func randomPoly(rng *rand.Rand, maxBytes int) Polynomial {
	p := make(Polynomial, rng.Intn(maxBytes+1))
	if _, err := rng.Read(p); err != nil {
		panic(err)
	}
	return normalize(p)
}

func TestPolySquareAndSqrt(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	for i := 0; i < 200; i++ {
		p := randomPoly(rng, 8)
		square := polySquare(p)
		if got := polySqrt(square); !equalPoly(got, normalize(p)) {
			t.Fatalf("polySqrt(polySquare(% X)) = % X, want % X", p, got, p)
		}
		if d := polyDerivative(square); len(d) != 0 {
			t.Fatalf("derivative of square % X = % X, want zero", square, d)
		}
	}
}

func TestPolyDerivativeKnownValues(t *testing.T) {
	tests := []struct {
		name string
		p    Polynomial
		want Polynomial
	}{
		{"zero", nil, nil},
		{"one", Polynomial{0x01}, nil},
		{"x", Polynomial{0x02}, Polynomial{0x01}},
		{"x^2", Polynomial{0x04}, nil},
		{"x^3", Polynomial{0x08}, Polynomial{0x04}},
		{"x^2+1", Polynomial{0x05}, nil},
		{"AES modulus polynomial", ModulusPolynomial(0x1B), Polynomial{0x05}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := polyDerivative(tt.p); !equalPoly(got, tt.want) {
				t.Fatalf("polyDerivative(% X) = % X, want % X", tt.p, got, tt.want)
			}
		})
	}
}

func TestPolyDivModReconstruction(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	for i := 0; i < 200; i++ {
		a := randomPoly(rng, 8)
		f := randomPoly(rng, 6)
		if len(f) == 0 {
			continue
		}
		q, r := polyDivMod(a, f)
		rebuilt := xorPoly(polyMul(q, f), r)
		if !equalPoly(rebuilt, normalize(a)) {
			t.Fatalf("q*f + r = % X, want % X (a = % X, f = % X)", rebuilt, a, a, f)
		}
		if degreeOf(r) >= degreeOf(f) {
			t.Fatalf("remainder degree %d is not below divisor degree %d (a = % X, f = % X)",
				degreeOf(r), degreeOf(f), a, f)
		}
	}
}

func TestPolyGCD(t *testing.T) {
	rng := rand.New(rand.NewSource(13))
	for i := 0; i < 100; i++ {
		a := randomPoly(rng, 6)
		b := randomPoly(rng, 6)
		g := polyGCD(a, b)
		if len(a) > 0 && len(g) > 0 {
			if rem := polyMod(a, g); len(rem) != 0 {
				t.Fatalf("gcd % X does not divide % X", g, a)
			}
		}
		if len(b) > 0 && len(g) > 0 {
			if rem := polyMod(b, g); len(rem) != 0 {
				t.Fatalf("gcd % X does not divide % X", g, b)
			}
		}
		if !equalPoly(polyGCD(a, nil), normalize(a)) {
			t.Fatalf("gcd(% X, 0) = % X, want % X", a, polyGCD(a, nil), normalize(a))
		}
		if !equalPoly(polyGCD(nil, b), normalize(b)) {
			t.Fatalf("gcd(0, % X) = % X, want % X", b, polyGCD(nil, b), normalize(b))
		}
	}
}

func TestPolyMulProperties(t *testing.T) {
	rng := rand.New(rand.NewSource(17))
	for i := 0; i < 100; i++ {
		a := randomPoly(rng, 5)
		b := randomPoly(rng, 5)
		c := randomPoly(rng, 5)
		if !equalPoly(polyMul(a, b), polyMul(b, a)) {
			t.Fatalf("polyMul is not commutative for % X and % X", a, b)
		}
		left := polyMul(a, xorPoly(b, c))
		right := xorPoly(polyMul(a, b), polyMul(a, c))
		if !equalPoly(left, right) {
			t.Fatalf("polyMul is not distributive for % X, % X, % X", a, b, c)
		}
	}
	if got := polyMul(Polynomial{0x02}, Polynomial{0x02}); !equalPoly(got, Polynomial{0x04}) {
		t.Fatalf("x*x = % X, want x^2", got)
	}
	if got := polyMul(ModulusPolynomial(0x1B), Polynomial{0x02}); !equalPoly(got, Polynomial{0x36, 0x02}) {
		t.Fatalf("AES modulus * x = % X, want % X", got, Polynomial{0x36, 0x02})
	}
}

func TestCoeff(t *testing.T) {
	p := Polynomial{0x05, 0x01} // x^8 + x^2 + 1
	tests := []struct {
		i    int
		want int
	}{
		{-1, 0},
		{0, 1},
		{1, 0},
		{2, 1},
		{3, 0},
		{8, 1},
		{9, 0},
		{100, 0},
	}
	for _, tt := range tests {
		if got := coeff(p, tt.i); got != tt.want {
			t.Fatalf("coeff(% X, %d) = %d, want %d", p, tt.i, got, tt.want)
		}
	}
	if got := coeff(nil, 0); got != 0 {
		t.Fatalf("coeff(0, 0) = %d, want 0", got)
	}
}

func TestComparePoly(t *testing.T) {
	tests := []struct {
		a, b Polynomial
		want int
	}{
		{Polynomial{0x1B, 0x01}, Polynomial{0x1D, 0x01}, -1},
		{Polynomial{0x1D, 0x01}, Polynomial{0x1B, 0x01}, 1},
		{Polynomial{0x1B, 0x01}, Polynomial{0x1B, 0x01}, 0},
		{Polynomial{0x02}, Polynomial{0x02, 0x01}, -1},
		{Polynomial{0x02, 0x01}, Polynomial{0x02}, 1},
		{Polynomial{0x01}, Polynomial{0x01, 0x00}, 0},
	}
	for _, tt := range tests {
		if got := comparePoly(tt.a, tt.b); got != tt.want {
			t.Fatalf("comparePoly(% X, % X) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestPrimeDivisors(t *testing.T) {
	tests := []struct {
		n    int
		want []int
	}{
		{1, nil},
		{2, []int{2}},
		{8, []int{2}},
		{12, []int{2, 3}},
		{240, []int{2, 3, 5}},
		{97, []int{97}},
	}
	for _, tt := range tests {
		got := primeDivisors(tt.n)
		if len(got) != len(tt.want) {
			t.Fatalf("primeDivisors(%d) = %v, want %v", tt.n, got, tt.want)
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Fatalf("primeDivisors(%d) = %v, want %v", tt.n, got, tt.want)
			}
		}
	}
}

// polyGCD returns the greatest common divisor of a and b. Since every
// polynomial is monic in this representation the gcd is monic as well.
func polyGCD(a, b Polynomial) Polynomial {
	a, b = clonePoly(a), clonePoly(b)
	for len(b) > 0 {
		a, b = b, polyMod(a, b)
	}
	return a
}

// spreadBits maps every byte to its bit-interleaved value: bit i of b moves
// to bit 2*i. It is used for fast squaring.
var spreadBits = func() [256]uint16 {
	var t [256]uint16
	for b := 0; b < 256; b++ {
		for i := 0; i < 8; i++ {
			if b>>uint(i)&1 != 0 {
				t[b] |= 1 << uint(2*i)
			}
		}
	}
	return t
}()

// polySquare returns p*p over GF(2). Squaring is linear in characteristic
// two, so it only spreads the coefficients to the even positions.
func polySquare(p Polynomial) Polynomial {
	p = normalize(p)
	if len(p) == 0 {
		return nil
	}
	r := make(Polynomial, 2*len(p))
	for i, v := range p {
		s := spreadBits[v]
		r[2*i] ^= byte(s)
		r[2*i+1] ^= byte(s >> 8)
	}
	return normalize(r)
}

// polyDerivative returns the formal derivative of p. In characteristic two
// only coefficients of odd powers of x survive, each shifting one position
// down: (x^k)' is x^(k-1) for odd k and zero for even k.
func polyDerivative(p Polynomial) Polynomial {
	p = normalize(p)
	if len(p) == 0 {
		return nil
	}
	r := make(Polynomial, len(p))
	for i, v := range p {
		r[i] = (v & 0xAA) >> 1
	}
	return normalize(r)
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

// primeDivisors returns the distinct prime divisors of n in ascending
// order.
func primeDivisors(n int) []int {
	var out []int
	for d := 2; d*d <= n; d++ {
		if n%d != 0 {
			continue
		}
		out = append(out, d)
		for n%d == 0 {
			n /= d
		}
	}
	if n > 1 {
		out = append(out, n)
	}
	return out
}

func TestTrialDivisorCarry(t *testing.T) {
	const degree = 65
	p := newTrialDivisor(degree)
	if degreeOf(p) != degree || p[8] != 2 {
		t.Fatalf("first divisor = % X, want x^65", p)
	}
	for i := range p[:8] {
		p[i] = 0xFF
	}
	if !nextTrialDivisor(p, degree) || !equalPoly(p, Polynomial{8: 3}) {
		t.Fatalf("divisor after carry = % X, want x^65 + x^64", p)
	}
	for i := range p[:8] {
		p[i] = 0xFF
	}
	if nextTrialDivisor(p, degree) {
		t.Fatal("enumeration continued past the last divisor of degree 65")
	}
}
