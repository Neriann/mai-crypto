package primality

import (
	"crypto_lab2/internal/numbertheory"
	"errors"
	"math"
	"math/big"
	"testing"
)

func newTests(t *testing.T) []Test {
	t.Helper()

	service := numbertheory.NewService()

	fermat, err := NewFermat(service)
	if err != nil {
		t.Fatal(err)
	}
	solovayStrassen, err := NewSolovayStrassen(service)
	if err != nil {
		t.Fatal(err)
	}
	millerRabin, err := NewMillerRabin(service)
	if err != nil {
		t.Fatal(err)
	}
	return []Test{fermat, solovayStrassen, millerRabin}
}

func TestKnownPrimesAndComposites(t *testing.T) {
	tests := newTests(t)

	primes := []int64{2, 3, 5, 41, 104729, 2147483647}
	composites := []int64{0, 1, 4, 9, 10403, 561, 2147483649}

	for _, test := range tests {
		t.Run(test.Name(), func(t *testing.T) {
			for _, value := range primes {
				got, err := test.IsPrime(big.NewInt(value), 0.999)
				if err != nil {
					t.Fatalf("IsPrime(%d): %v", value, err)
				}
				if !got {
					t.Fatalf("IsPrime(%d) = false, want true", value)
				}
			}

			for _, value := range composites {
				got, err := test.IsPrime(big.NewInt(value), 0.999)
				if err != nil {
					t.Fatalf("IsPrime(%d): %v", value, err)
				}
				if got {
					t.Fatalf("IsPrime(%d) = true, want false", value)
				}
			}
		})
	}
}

func TestProbabilityValidation(t *testing.T) {
	tests := newTests(t)
	for _, test := range tests {
		for _, probability := range []float64{0, 0.49, 1, 1.5, math.NaN()} {
			if _, err := test.IsPrime(big.NewInt(104729), probability); err == nil {
				t.Fatalf("%s: probability %v: expected an error", test.Name(), probability)
			}
		}
	}
}

func TestNegativeAndNilValues(t *testing.T) {
	tests := newTests(t)
	for _, test := range tests {
		if _, err := test.IsPrime(nil, 0.9); err == nil {
			t.Fatalf("%s: nil value: expected an error", test.Name())
		}
		if _, err := test.IsPrime(big.NewInt(-7), 0.9); err == nil {
			t.Fatalf("%s: negative value: expected an error", test.Name())
		}
	}
}

func TestRounds(t *testing.T) {
	base, err := NewBase("custom", 0.5, func(n *big.Int) (bool, error) {
		return true, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		probability float64
		want        int
	}{
		{0.5, 1},
		{0.75, 2},
		{0.99, 7},
		{0.999, 10},
	}

	for _, test := range tests {
		got, err := base.Rounds(test.probability)
		if err != nil {
			t.Fatal(err)
		}
		if got != test.want {
			t.Fatalf("Rounds(%v) = %d, want %d", test.probability, got, test.want)
		}
	}
}

func TestTemplateMethodCallsIteration(t *testing.T) {
	calls := 0
	base, err := NewBase("counting", 0.5, func(n *big.Int) (bool, error) {
		calls++
		return true, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	rounds, err := base.Rounds(0.99)
	if err != nil {
		t.Fatal(err)
	}

	got, err := base.IsPrime(big.NewInt(104729), 0.99)
	if err != nil {
		t.Fatal(err)
	}
	if !got {
		t.Fatal("IsPrime returned false for a prime")
	}
	if calls != rounds {
		t.Fatalf("iteration called %d times, want %d", calls, rounds)
	}
}

func TestTemplateMethodStopsAtWitness(t *testing.T) {
	calls := 0
	base, err := NewBase("witness", 0.5, func(n *big.Int) (bool, error) {
		calls++
		return false, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	got, err := base.IsPrime(big.NewInt(104729), 0.999)
	if err != nil {
		t.Fatal(err)
	}
	if got {
		t.Fatal("IsPrime returned true when an iteration found a witness")
	}
	if calls != 1 {
		t.Fatalf("iteration called %d times, want 1", calls)
	}
}

func TestTemplateMethodPropagatesIterationError(t *testing.T) {
	sentinel := errors.New("iteration failed")
	base, err := NewBase("error", 0.5, func(n *big.Int) (bool, error) {
		return false, sentinel
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := base.IsPrime(big.NewInt(104729), 0.9); !errors.Is(err, sentinel) {
		t.Fatalf("IsPrime error = %v, want %v", err, sentinel)
	}
}

func TestNewBaseValidation(t *testing.T) {
	iteration := func(n *big.Int) (bool, error) { return true, nil }

	if _, err := NewBase("", 0.5, iteration); err == nil {
		t.Fatal("expected an error for an empty name")
	}
	for _, bound := range []float64{0, 1, -0.5, 1.5, math.NaN()} {
		if _, err := NewBase("test", bound, iteration); err == nil {
			t.Fatalf("bound %v: expected an error", bound)
		}
	}
	if _, err := NewBase("test", 0.5, nil); err == nil {
		t.Fatal("expected an error for a nil iteration")
	}
}
