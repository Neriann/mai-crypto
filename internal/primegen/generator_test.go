package primegen

import (
	"crypto_lab2/internal/primality"
	"math/big"
	"testing"
)

type recordingTest struct {
	minProbability float64
	calls          int
}

func (r *recordingTest) Name() string {
	return "recording"
}

func (r *recordingTest) IsPrime(n *big.Int, minProbability float64) (bool, error) {
	r.calls++
	r.minProbability = minProbability
	return true, nil
}

var _ primality.Test = (*recordingTest)(nil)

func TestNextProducesRequestedLength(t *testing.T) {
	test := &recordingTest{}
	generator, err := New(test, 128, 0.999)
	if err != nil {
		t.Fatal(err)
	}

	prime, err := generator.Next()
	if err != nil {
		t.Fatal(err)
	}

	if got, want := prime.BitLen(), 128; got != want {
		t.Fatalf("generated number has %d bits, want %d", got, want)
	}
	if prime.Bit(127) != 1 || prime.Bit(126) != 1 {
		t.Fatal("the two most significant bits must be set")
	}
	if prime.Bit(0) != 1 {
		t.Fatal("the generated number must be odd")
	}
	if test.calls == 0 {
		t.Fatal("the primality test was not called")
	}
	if test.minProbability != 0.999 {
		t.Fatalf("primality test probability = %v, want 0.999", test.minProbability)
	}
}

func TestNewValidation(t *testing.T) {
	if _, err := New(nil, 128, 0.999); err == nil {
		t.Fatal("expected an error for a nil test")
	}
	if _, err := New(&recordingTest{}, 8, 0.999); err == nil {
		t.Fatal("expected an error for a short bit length")
	}
	if _, err := New(&recordingTest{}, 128, 0.49); err == nil {
		t.Fatal("expected an error for a probability below 0.5")
	}
	if _, err := New(&recordingTest{}, 128, 1); err == nil {
		t.Fatal("expected an error for probability 1")
	}
}

func TestHasSmallFactor(t *testing.T) {
	value := new(big.Int)
	for _, factor := range []int64{3, 5, 7, 997} {
		value.Mul(big.NewInt(factor), big.NewInt(104729))
		if !hasSmallFactor(value) {
			t.Fatalf("%s has the small factor %d", value, factor)
		}
	}
	if hasSmallFactor(big.NewInt(104729)) {
		t.Fatal("104729 has no factor from the small-prime table")
	}
}
