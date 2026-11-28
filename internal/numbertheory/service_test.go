package numbertheory

import (
	"math/big"
	"testing"
)

func mustInt(t *testing.T, value int64) *big.Int {
	t.Helper()
	return big.NewInt(value)
}

func mustBig(t *testing.T, value string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(value, 10)
	if !ok {
		t.Fatalf("invalid integer %q", value)
	}
	return n
}

func assertInt(t *testing.T, got *big.Int, want *big.Int) {
	t.Helper()
	if got.Cmp(want) != 0 {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestLegendreSymbol(t *testing.T) {
	service := NewService()
	tests := []struct {
		name string
		a    int64
		p    int64
		want int
	}{
		{"zero", 0, 11, 0},
		{"multiple-of-p", 22, 11, 0},
		{"quadratic-residue", 3, 11, 1},
		{"another-residue", 5, 11, 1},
		{"non-residue", 2, 11, -1},
		{"minus-one-non-residue", 10, 11, -1},
		{"one", 1, 13, 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := service.Legendre(mustInt(t, test.a), mustInt(t, test.p))
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("Legendre(%d, %d) = %d, want %d", test.a, test.p, got, test.want)
			}
		})
	}

	for _, modulus := range []int64{2, 4, 9, -11} {
		if _, err := service.Legendre(mustInt(t, 2), mustInt(t, modulus)); err == nil {
			t.Fatalf("Legendre with invalid modulus %d: expected an error", modulus)
		}
	}
}

func TestJacobiSymbol(t *testing.T) {
	service := NewService()
	tests := []struct {
		name string
		a    int64
		n    int64
		want int
	}{
		{"one", 5, 1, 1},
		{"zero", 0, 9, 0},
		{"two-over-fifteen", 2, 15, 1},
		{"five-over-twenty-one", 5, 21, 1},
		{"three-over-nine", 3, 9, 0},
		{"minus-one-over-nine", -1, 9, 1},
		{"seven-over-fifteen", 7, 15, -1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := service.Jacobi(mustInt(t, test.a), mustInt(t, test.n))
			if err != nil {
				t.Fatal(err)
			}
			if got != test.want {
				t.Fatalf("Jacobi(%d, %d) = %d, want %d", test.a, test.n, got, test.want)
			}
		})
	}

	for _, modulus := range []int64{0, -5, 4, 10} {
		if _, err := service.Jacobi(mustInt(t, 2), mustInt(t, modulus)); err == nil {
			t.Fatalf("Jacobi with invalid modulus %d: expected an error", modulus)
		}
	}
}

func TestGCDVariants(t *testing.T) {
	service := NewService()
	tests := []struct {
		a, b int64
		want int64
	}{
		{240, 46, 2},
		{0, 0, 0},
		{0, 7, 7},
		{7, 0, 7},
		{-24, 18, 6},
		{18, -24, 6},
		{-24, -18, 6},
		{17, 13, 1},
		{100, 100, 100},
	}

	for _, test := range tests {
		euclid, err := service.GCD(mustInt(t, test.a), mustInt(t, test.b))
		if err != nil {
			t.Fatal(err)
		}
		binary, err := service.BinaryGCD(mustInt(t, test.a), mustInt(t, test.b))
		if err != nil {
			t.Fatal(err)
		}
		want := mustInt(t, test.want)
		assertInt(t, euclid, want)
		assertInt(t, binary, want)
	}
}

func TestExtendedGCD(t *testing.T) {
	service := NewService()
	pairs := [][2]int64{
		{240, 46},
		{0, 0},
		{0, 7},
		{-24, 18},
		{18, -24},
		{17, 13},
		{1, 1},
	}

	for _, pair := range pairs {
		result, err := service.ExtendedGCD(mustInt(t, pair[0]), mustInt(t, pair[1]))
		if err != nil {
			t.Fatal(err)
		}

		gcd, err := service.GCD(mustInt(t, pair[0]), mustInt(t, pair[1]))
		if err != nil {
			t.Fatal(err)
		}
		assertInt(t, result.GCD, gcd)

		a := mustInt(t, pair[0])
		b := mustInt(t, pair[1])
		left := new(big.Int).Add(
			new(big.Int).Mul(a, result.X),
			new(big.Int).Mul(b, result.Y),
		)
		assertInt(t, left, result.GCD)
	}
}

func TestModPow(t *testing.T) {
	service := NewService()
	tests := []struct {
		base, exponent, modulus int64
		want                    int64
	}{
		{2, 10, 1000, 24},
		{3, 200, 50, 1},
		{0, 0, 7, 1},
		{5, 0, 7, 1},
		{5, 3, 1, 0},
		{3, -1, 7, 5},
		{2, -3, 9, 8},
		{-2, 5, 7, 3},
	}

	for _, test := range tests {
		got, err := service.ModPow(
			mustInt(t, test.base),
			mustInt(t, test.exponent),
			mustInt(t, test.modulus),
		)
		if err != nil {
			t.Fatal(err)
		}
		assertInt(t, got, mustInt(t, test.want))
	}

	if _, err := service.ModPow(mustInt(t, 2), mustInt(t, 3), mustInt(t, 0)); err == nil {
		t.Fatal("expected an error for a zero modulus")
	}
	if _, err := service.ModPow(mustInt(t, 6), mustInt(t, -1), mustInt(t, 9)); err == nil {
		t.Fatal("expected an error for a non-invertible negative exponent")
	}
}

func TestModInverse(t *testing.T) {
	service := NewService()
	tests := []struct {
		a, m int64
		want int64
	}{
		{3, 11, 4},
		{17, 3120, 2753},
		{-3, 11, 7},
	}

	for _, test := range tests {
		got, err := service.ModInverse(mustInt(t, test.a), mustInt(t, test.m))
		if err != nil {
			t.Fatal(err)
		}
		assertInt(t, got, mustInt(t, test.want))
	}

	if _, err := service.ModInverse(mustInt(t, 6), mustInt(t, 9)); err == nil {
		t.Fatal("expected an error for a non-invertible value")
	}
}

func TestEulerPhiThreeWays(t *testing.T) {
	service := NewService()
	tests := []struct {
		n    int64
		want int64
	}{
		{1, 1},
		{2, 1},
		{3, 2},
		{6, 2},
		{9, 6},
		{36, 12},
		{97, 96},
		{360, 96},
		{1000, 400},
	}

	for _, test := range tests {
		n := mustInt(t, test.n)
		want := mustInt(t, test.want)

		byDefinition, err := service.EulerPhiByDefinition(n)
		if err != nil {
			t.Fatal(err)
		}
		byFactorization, err := service.EulerPhiByFactorization(n)
		if err != nil {
			t.Fatal(err)
		}
		byDFT, err := service.EulerPhiByDFT(n)
		if err != nil {
			t.Fatal(err)
		}

		assertInt(t, byDefinition, want)
		assertInt(t, byFactorization, want)
		assertInt(t, byDFT, want)
	}

	for _, n := range []int64{0, -10} {
		if _, err := service.EulerPhiByDefinition(mustInt(t, n)); err == nil {
			t.Fatalf("definition phi(%d): expected an error", n)
		}
		if _, err := service.EulerPhiByFactorization(mustInt(t, n)); err == nil {
			t.Fatalf("factorization phi(%d): expected an error", n)
		}
		if _, err := service.EulerPhiByDFT(mustInt(t, n)); err == nil {
			t.Fatalf("DFT phi(%d): expected an error", n)
		}
	}
}

func TestEulerPhiThreeWaysAgree(t *testing.T) {
	service := NewService()

	for n := int64(1); n <= 200; n++ {
		value := big.NewInt(n)

		byDefinition, err := service.EulerPhiByDefinition(value)
		if err != nil {
			t.Fatal(err)
		}
		byFactorization, err := service.EulerPhiByFactorization(value)
		if err != nil {
			t.Fatal(err)
		}
		byDFT, err := service.EulerPhiByDFT(value)
		if err != nil {
			t.Fatal(err)
		}

		assertInt(t, byFactorization, byDefinition)
		assertInt(t, byDFT, byDefinition)
	}
}

func TestCarmichaelLambda(t *testing.T) {
	service := NewService()
	tests := []struct {
		n    int64
		want int64
	}{
		{1, 1},
		{2, 1},
		{3, 2},
		{4, 2},
		{8, 2},
		{9, 6},
		{16, 4},
		{36, 6},
		{97, 96},
		{561, 80},
		{1000, 100},
	}

	for _, test := range tests {
		got, err := service.CarmichaelLambda(mustInt(t, test.n))
		if err != nil {
			t.Fatal(err)
		}
		assertInt(t, got, mustInt(t, test.want))
	}
}

func TestPrimeFactorization(t *testing.T) {
	service := NewService()
	tests := []struct {
		n    int64
		want []PrimePower
	}{
		{1, nil},
		{2, []PrimePower{{big.NewInt(2), 1}}},
		{360, []PrimePower{{big.NewInt(2), 3}, {big.NewInt(3), 2}, {big.NewInt(5), 1}}},
		{97, []PrimePower{{big.NewInt(97), 1}}},
		{9, []PrimePower{{big.NewInt(3), 2}}},
	}

	for _, test := range tests {
		got, err := service.PrimeFactorization(mustInt(t, test.n))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(test.want) {
			t.Fatalf("factorization of %d has %d factors, want %d", test.n, len(got), len(test.want))
		}
		for i := range got {
			assertInt(t, got[i].Prime, test.want[i].Prime)
			if got[i].Exponent != test.want[i].Exponent {
				t.Fatalf("factor %d of %d has exponent %d, want %d",
					i, test.n, got[i].Exponent, test.want[i].Exponent)
			}
		}
	}

	if _, err := service.PrimeFactorization(mustInt(t, 0)); err == nil {
		t.Fatal("expected an error for zero")
	}
	if _, err := service.PrimeFactorization(mustInt(t, -5)); err == nil {
		t.Fatal("expected an error for a negative value")
	}
}

func TestDFTLimit(t *testing.T) {
	service := NewService()
	tooLarge := new(big.Int).Lsh(big.NewInt(1), 54)
	if _, err := service.EulerPhiByDFT(tooLarge); err == nil {
		t.Fatal("expected an error above the float64 limit")
	}
}
