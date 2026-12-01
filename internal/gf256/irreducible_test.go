package gf256_test

import (
	"bytes"
	"math/bits"
	"testing"

	"crypto/internal/gf256"
)

// expectedIrreducibleModuli is the complete list of degree-eight irreducible
// polynomials over GF(2) in modulus-byte form. It is duplicated here on
// purpose so the test pins the computed result.
var expectedIrreducibleModuli = []byte{
	0x1B, 0x1D, 0x2B, 0x2D, 0x39, 0x3F, 0x4D, 0x5F, 0x63, 0x65,
	0x69, 0x71, 0x77, 0x7B, 0x87, 0x8B, 0x8D, 0x9F, 0xA3, 0xA9,
	0xB1, 0xBD, 0xC3, 0xCF, 0xD7, 0xDD, 0xE7, 0xF3, 0xF5, 0xF9,
}

func TestIrreduciblePolynomials(t *testing.T) {
	s := gf256.Service{}
	got := s.IrreduciblePolynomials()
	if !bytes.Equal(got, expectedIrreducibleModuli) {
		t.Fatalf("IrreduciblePolynomials() = % X, want % X", got, expectedIrreducibleModuli)
	}
	if len(got) != 30 {
		t.Fatalf("len(IrreduciblePolynomials()) = %d, want 30", len(got))
	}
	set := make(map[byte]bool, len(got))
	for i, m := range got {
		if i > 0 && got[i-1] >= m {
			t.Fatalf("IrreduciblePolynomials() is not strictly ascending at index %d: %#02x then %#02x",
				i, got[i-1], m)
		}
		if !s.IsIrreducible(m) {
			t.Fatalf("IsIrreducible(%#02x) = false for an entry of IrreduciblePolynomials()", m)
		}
		set[m] = true
	}
	brute := make(map[byte]bool, 30)
	afterX, afterXPlusOne := 0, 0
	for m := 0; m < 256; m++ {
		f := uint16(m) | 0x100
		if f&1 != 0 {
			afterX++
			if bits.OnesCount16(f)&1 != 0 {
				afterXPlusOne++
			}
		}
		irreducible := s.IsIrreducible(byte(m))
		if general := s.IsIrreduciblePolynomial(gf256.ModulusPolynomial(byte(m))); general != irreducible {
			t.Fatalf("irreducibility checks disagree for modulus %#02x", m)
		}
		if irreducible {
			brute[byte(m)] = true
		}
	}
	if afterX != 128 || afterXPlusOne != 64 {
		t.Fatalf("candidate counts after linear divisors = %d, %d, want 128, 64", afterX, afterXPlusOne)
	}
	if len(brute) != len(set) {
		t.Fatalf("brute-force scan found %d irreducible moduli, IrreduciblePolynomials returned %d",
			len(brute), len(set))
	}
	for m := range brute {
		if !set[m] {
			t.Fatalf("brute-force scan found irreducible modulus %#02x missing from IrreduciblePolynomials()", m)
		}
	}
}

func TestIsIrreduciblePolynomial(t *testing.T) {
	s := gf256.Service{}
	productOfTwo := refMul(gf256.ModulusPolynomial(0x1B), gf256.ModulusPolynomial(0x1D))
	tests := []struct {
		name string
		p    gf256.Polynomial
		want bool
	}{
		{"zero polynomial", nil, false},
		{"constant one", gf256.Polynomial{0x01}, false},
		{"constant zero byte", gf256.Polynomial{0x00}, false},
		{"x", gf256.Polynomial{0x02}, true},
		{"x+1", gf256.Polynomial{0x03}, true},
		{"x^2+1", gf256.Polynomial{0x05}, false},
		{"x^2+x+1", gf256.Polynomial{0x07}, true},
		{"x^3+x+1", gf256.Polynomial{0x0B}, true},
		{"x^3+x^2+1", gf256.Polynomial{0x0D}, true},
		{"x^3+x^2+x+1", gf256.Polynomial{0x0F}, false},
		{"AES modulus polynomial", gf256.ModulusPolynomial(0x1B), true},
		{"reducible modulus polynomial 0x99", gf256.ModulusPolynomial(0x99), false},
		{"product of two degree-8 irreducibles", productOfTwo, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.IsIrreduciblePolynomial(tt.p); got != tt.want {
				t.Fatalf("IsIrreduciblePolynomial(% X) = %v, want %v", tt.p, got, tt.want)
			}
		})
	}
	for _, m := range expectedIrreducibleModuli {
		if !s.IsIrreduciblePolynomial(gf256.ModulusPolynomial(m)) {
			t.Fatalf("IsIrreduciblePolynomial(ModulusPolynomial(%#02x)) = false, want true", m)
		}
	}
}
