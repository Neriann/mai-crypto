package numbertheory

import (
	"math/big"
	"strings"
	"testing"
)

func mustBig(t *testing.T, value string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(value, 10)
	if !ok {
		t.Fatalf("invalid integer %q", value)
	}
	return n
}

func assertBig(t *testing.T, got *big.Int, want string) {
	t.Helper()
	expected := mustBig(t, want)
	if got.Cmp(expected) != 0 {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestGCD(t *testing.T) {
	service := Service{}
	tests := []struct {
		a, b, want string
	}{
		{"240", "46", "2"},
		{"0", "0", "0"},
		{"0", "7", "7"},
		{"7", "0", "7"},
		{"-24", "18", "6"},
		{"18", "-24", "6"},
		{"-24", "-18", "6"},
		{"17", "13", "1"},
		{"100", "100", "100"},
		{"65537", "65535", "1"},
	}
	for _, test := range tests {
		a, b := mustBig(t, test.a), mustBig(t, test.b)
		got, err := service.GCD(a, b)
		if err != nil {
			t.Fatalf("GCD(%s, %s): %v", test.a, test.b, err)
		}
		assertBig(t, got, test.want)
		if a.String() != test.a || b.String() != test.b {
			t.Fatalf("GCD(%s, %s) modified its arguments", test.a, test.b)
		}
	}

	if _, err := service.GCD(nil, big.NewInt(1)); err == nil {
		t.Fatal("GCD(nil, 1): expected an error")
	}
	if _, err := service.GCD(big.NewInt(1), nil); err == nil {
		t.Fatal("GCD(1, nil): expected an error")
	}
	if _, err := service.GCD(nil, nil); err == nil {
		t.Fatal("GCD(nil, nil): expected an error")
	}
}

func TestModPow(t *testing.T) {
	service := Service{}
	tests := []struct {
		base, exponent, modulus, want string
	}{
		{"2", "10", "1000", "24"},
		{"3", "0", "7", "1"},
		{"0", "5", "7", "0"},
		{"0", "0", "7", "1"},
		{"2", "100", "101", "1"},
		{"-2", "3", "7", "6"},
		{"123456789", "0", "1000000007", "1"},
		{"5", "3", "1", "0"},
		{"2", "4096", "65537", "1"},
	}
	for _, test := range tests {
		base, exponent := mustBig(t, test.base), mustBig(t, test.exponent)
		modulus := mustBig(t, test.modulus)
		got, err := service.ModPow(base, exponent, modulus)
		if err != nil {
			t.Fatalf("ModPow(%s, %s, %s): %v", test.base, test.exponent, test.modulus, err)
		}
		assertBig(t, got, test.want)
	}

	invalid := []struct {
		name              string
		base, exponent, m *big.Int
	}{
		{"nil base", nil, big.NewInt(2), big.NewInt(7)},
		{"nil exponent", big.NewInt(2), nil, big.NewInt(7)},
		{"nil modulus", big.NewInt(2), big.NewInt(2), nil},
		{"zero modulus", big.NewInt(2), big.NewInt(2), big.NewInt(0)},
		{"negative modulus", big.NewInt(2), big.NewInt(2), big.NewInt(-7)},
		{"negative exponent", big.NewInt(2), big.NewInt(-2), big.NewInt(7)},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			if _, err := service.ModPow(test.base, test.exponent, test.m); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestIsPrimeKnownValues(t *testing.T) {
	service := Service{}
	tests := []struct {
		n     string
		prime bool
	}{
		{"1", false},
		{"2", true},
		{"3", true},
		{"4", false},
		{"9", false},
		{"15", false},
		{"97", true},
		{"561", false},
		{"1105", false},
		{"2047", false},
		{"65537", true},
		{"3215031751", false},
		{"2305843009213693951", true}, // 2^61 - 1, a Mersenne prime.
		{"170141183460469231731687303715884105727", true}, // 2^127 - 1, a Mersenne prime.
		{"147573952589676412927", false},                  // 2^67 - 1, composite.
		{"318665857834031151167460", false},               // even, just below the deterministic bound.
		{"4295229443", false},                             // 65537 * 65539.
	}
	for _, test := range tests {
		n := mustBig(t, test.n)
		got, err := service.IsPrime(n, len(millerRabinBases))
		if err != nil {
			t.Fatalf("IsPrime(%s): %v", test.n, err)
		}
		if got != test.prime {
			t.Fatalf("IsPrime(%s) = %v, want %v", test.n, got, test.prime)
		}
		if n.String() != test.n {
			t.Fatalf("IsPrime(%s) modified its argument", test.n)
		}
	}
}

func TestIsPrimeMatchesTrialDivision(t *testing.T) {
	service := Service{}
	for n := int64(1); n <= 2000; n++ {
		value := big.NewInt(n)
		got, err := service.IsPrime(value, len(millerRabinBases))
		if err != nil {
			t.Fatalf("IsPrime(%d): %v", n, err)
		}
		want := isPrimeByTrialDivision(n)
		if got != want {
			t.Fatalf("IsPrime(%d) = %v, want %v", n, got, want)
		}
	}
}

func TestIsPrimeProbabilisticRounds(t *testing.T) {
	service := Service{}
	// 2047 = 23 * 89 is a strong pseudoprime to base 2, so a single round
	// accepts it while the deterministic twelve-base run rejects it.
	if got, err := service.IsPrime(big.NewInt(2047), 1); err != nil || !got {
		t.Fatalf("IsPrime(2047, 1) = %v, %v; want a single-round acceptance", got, err)
	}
	if got, err := service.IsPrime(big.NewInt(2047), 12); err != nil || got {
		t.Fatalf("IsPrime(2047, 12) = %v, %v; want a rejection", got, err)
	}
}

func TestIsPrimeErrors(t *testing.T) {
	service := Service{}
	for _, n := range []*big.Int{nil, big.NewInt(0), big.NewInt(-7)} {
		if _, err := service.IsPrime(n, 12); err == nil {
			t.Fatalf("IsPrime(%v, 12): expected an error", n)
		}
	}
	n := big.NewInt(97)
	for _, rounds := range []int{0, -1, len(millerRabinBases) + 1} {
		if _, err := service.IsPrime(n, rounds); err == nil {
			t.Fatalf("IsPrime(97, %d): expected an error", rounds)
		}
	}
}

func isPrimeByTrialDivision(n int64) bool {
	if n < 2 {
		return false
	}
	for divisor := int64(2); divisor*divisor <= n; divisor++ {
		if n%divisor == 0 {
			return false
		}
	}
	return true
}

func TestErrorsArePrefixed(t *testing.T) {
	service := Service{}
	_, err := service.PrimeFactorization(big.NewInt(0))
	if err == nil || !strings.HasPrefix(err.Error(), "numbertheory: ") {
		t.Fatalf("unexpected error %v", err)
	}
}
