package numbertheory

import (
	"math/big"
	"testing"
)

func TestPrimeFactorization(t *testing.T) {
	service := Service{}
	tests := []struct {
		name   string
		n      string
		primes []string
		powers []int
	}{
		{"one", "1", nil, nil},
		{"two", "2", []string{"2"}, []int{1}},
		{"four", "4", []string{"2"}, []int{2}},
		{"power-of-two", "1024", []string{"2"}, []int{10}},
		{"prime", "65537", []string{"65537"}, []int{1}},
		{"large-prime", "999983", []string{"999983"}, []int{1}},
		{"composite", "360", []string{"2", "3", "5"}, []int{3, 2, 1}},
		{"hundred-thousand", "100000", []string{"2", "5"}, []int{5, 5}},
		{"squarefree", "30030", []string{"2", "3", "5", "7", "11", "13"}, []int{1, 1, 1, 1, 1, 1}},
		{"odd-prime-power", "99991", []string{"99991"}, []int{1}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			n := mustBig(t, test.n)
			factors, err := service.PrimeFactorization(n)
			if err != nil {
				t.Fatal(err)
			}
			if len(factors) != len(test.primes) {
				t.Fatalf("got %d factors, want %d", len(factors), len(test.primes))
			}
			for i, factor := range factors {
				assertBig(t, factor.Prime, test.primes[i])
				if factor.Exponent != test.powers[i] {
					t.Fatalf("factor %s: exponent %d, want %d",
						factor.Prime, factor.Exponent, test.powers[i])
				}
			}
			if n.String() != test.n {
				t.Fatalf("PrimeFactorization modified its argument")
			}
		})
	}
}

func TestPrimeFactorizationErrors(t *testing.T) {
	service := Service{}
	for _, n := range []*big.Int{nil, big.NewInt(0), big.NewInt(-5)} {
		if _, err := service.PrimeFactorization(n); err == nil {
			t.Fatalf("PrimeFactorization(%v): expected an error", n)
		}
	}
}

func TestEulerPhi(t *testing.T) {
	service := Service{}
	tests := []struct {
		n, want string
	}{
		{"1", "1"},
		{"2", "1"},
		{"3", "2"},
		{"4", "2"},
		{"5", "4"},
		{"6", "2"},
		{"9", "6"},
		{"10", "4"},
		{"12", "4"},
		{"360", "96"},
		{"65537", "65536"},
		{"99991", "99990"},
		{"100000", "40000"},
	}
	for _, test := range tests {
		n := mustBig(t, test.n)
		got, err := service.EulerPhi(n)
		if err != nil {
			t.Fatalf("EulerPhi(%s): %v", test.n, err)
		}
		assertBig(t, got, test.want)
	}

	for _, n := range []*big.Int{nil, big.NewInt(0), big.NewInt(-1)} {
		if _, err := service.EulerPhi(n); err == nil {
			t.Fatalf("EulerPhi(%v): expected an error", n)
		}
	}
}

func TestEulerPhiMatchesDefinition(t *testing.T) {
	service := Service{}
	for n := int64(1); n <= 400; n++ {
		want := int64(0)
		for k := int64(1); k <= n; k++ {
			gcd, err := service.GCD(big.NewInt(k), big.NewInt(n))
			if err != nil {
				t.Fatal(err)
			}
			if gcd.Cmp(one) == 0 {
				want++
			}
		}
		got, err := service.EulerPhi(big.NewInt(n))
		if err != nil {
			t.Fatal(err)
		}
		if got.Cmp(big.NewInt(want)) != 0 {
			t.Fatalf("EulerPhi(%d) = %s, want %d", n, got, want)
		}
	}
}
