package gf256_test

import (
	"errors"
	"strings"
	"testing"

	"coursework/internal/gf256"
)

func TestAddAndSub(t *testing.T) {
	s := gf256.Service{}
	tests := []struct {
		a, b, want byte
	}{
		{0x00, 0x00, 0x00},
		{0x57, 0x83, 0xD4},
		{0x0F, 0xF0, 0xFF},
		{0xFF, 0xFF, 0x00},
		{0x12, 0x34, 0x26},
	}
	for _, tt := range tests {
		if got := s.Add(tt.a, tt.b); got != tt.want {
			t.Errorf("Add(%#02x, %#02x) = %#02x, want %#02x", tt.a, tt.b, got, tt.want)
		}
		if got := s.Sub(tt.a, tt.b); got != tt.want {
			t.Errorf("Sub(%#02x, %#02x) = %#02x, want %#02x", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestMulKnownValues(t *testing.T) {
	s := gf256.Service{}
	const aesModulus = 0x1B
	tests := []struct {
		a, b, want byte
	}{
		{0x57, 0x83, 0xC1},
		{0x57, 0x13, 0xFE},
		{0x57, 0x01, 0x57},
		{0x00, 0xFF, 0x00},
		{0xFF, 0x00, 0x00},
		{0x02, 0x80, 0x1B},
		{0x03, 0x03, 0x05},
		{0x80, 0x80, 0x9A},
	}
	for _, tt := range tests {
		got, err := s.Mul(tt.a, tt.b, aesModulus)
		if err != nil {
			t.Fatalf("Mul(%#02x, %#02x, %#02x) returned error: %v", tt.a, tt.b, aesModulus, err)
		}
		if got != tt.want {
			t.Errorf("Mul(%#02x, %#02x, %#02x) = %#02x, want %#02x",
				tt.a, tt.b, aesModulus, got, tt.want)
		}
	}
}

func TestMulCommutativity(t *testing.T) {
	s := gf256.Service{}
	for _, m := range []byte{0x1B, 0x8D, 0x9F} {
		for a := 0; a < 256; a++ {
			for b := 0; b < 256; b++ {
				ab, err := s.Mul(byte(a), byte(b), m)
				if err != nil {
					t.Fatalf("Mul(%#02x, %#02x, %#02x) returned error: %v", a, b, m, err)
				}
				ba, err := s.Mul(byte(b), byte(a), m)
				if err != nil {
					t.Fatalf("Mul(%#02x, %#02x, %#02x) returned error: %v", b, a, m, err)
				}
				if ab != ba {
					t.Fatalf("Mul(%#02x, %#02x, %#02x) = %#02x, but Mul(%#02x, %#02x, %#02x) = %#02x",
						a, b, m, ab, b, a, m, ba)
				}
			}
		}
	}
}

func TestMulZeroAndIdentity(t *testing.T) {
	s := gf256.Service{}
	for _, m := range s.IrreduciblePolynomials() {
		for a := 0; a < 256; a++ {
			if got, err := s.Mul(byte(a), 0x00, m); err != nil || got != 0 {
				t.Fatalf("Mul(%#02x, 0x00, %#02x) = %#02x, %v; want 0, nil", a, m, got, err)
			}
			if got, err := s.Mul(0x00, byte(a), m); err != nil || got != 0 {
				t.Fatalf("Mul(0x00, %#02x, %#02x) = %#02x, %v; want 0, nil", a, m, got, err)
			}
			if got, err := s.Mul(byte(a), 0x01, m); err != nil || got != byte(a) {
				t.Fatalf("Mul(%#02x, 0x01, %#02x) = %#02x, %v; want %#02x, nil", a, m, got, err, a)
			}
		}
	}
}

func TestInverseKnownValue(t *testing.T) {
	s := gf256.Service{}
	inv, err := s.Inverse(0x53, 0x1B)
	if err != nil {
		t.Fatalf("Inverse(0x53, 0x1B) returned error: %v", err)
	}
	if inv != 0xCA {
		t.Fatalf("Inverse(0x53, 0x1B) = %#02x, want 0xCA", inv)
	}
	product, err := s.Mul(0x53, inv, 0x1B)
	if err != nil {
		t.Fatalf("Mul(0x53, %#02x, 0x1B) returned error: %v", inv, err)
	}
	if product != 0x01 {
		t.Fatalf("0x53 * Inverse(0x53) = %#02x, want 0x01", product)
	}
}

// TestInverseAllElements checks a * Inverse(a) == 1 for every nonzero field
// element. The task specification named 0x99 as the fourth modulus, but
// x^8 + x^7 + x^4 + x^3 + 1 is reducible (see TestReducibleModulus), so the
// irreducible modulus 0x9F is used instead.
func TestInverseAllElements(t *testing.T) {
	s := gf256.Service{}
	moduli := []byte{0x1B, 0x1D, 0x8D, 0x9F}
	for _, m := range moduli {
		for a := 1; a < 256; a++ {
			checkInverse(t, s, byte(a), m)
		}
	}
	for _, m := range s.IrreduciblePolynomials() {
		for a := 1; a < 256; a++ {
			checkInverse(t, s, byte(a), m)
		}
	}
}

func checkInverse(t *testing.T, s gf256.Service, a, modulus byte) {
	t.Helper()
	inv, err := s.Inverse(a, modulus)
	if err != nil {
		t.Fatalf("Inverse(%#02x, %#02x) returned error: %v", a, modulus, err)
	}
	for _, pair := range [][2]byte{{a, inv}, {inv, a}} {
		product, err := s.Mul(pair[0], pair[1], modulus)
		if err != nil {
			t.Fatalf("Mul(%#02x, %#02x, %#02x) returned error: %v", pair[0], pair[1], modulus, err)
		}
		if product != 0x01 {
			t.Fatalf("%#02x * Inverse(%#02x, %#02x) = %#02x, want 0x01",
				pair[0], pair[0], modulus, product)
		}
	}
}

func TestReducibleModulus(t *testing.T) {
	s := gf256.Service{}
	// 0x99 is the modulus x^8 + x^7 + x^4 + x^3 + 1, which is reducible; it
	// is pinned here because the task spec mistakenly called it irreducible.
	moduli := []byte{0x00, 0x1A, 0x1C, 0x99}
	for _, m := range moduli {
		_, err := s.Mul(0x57, 0x83, m)
		if !errors.Is(err, gf256.ErrReducibleModulus) {
			t.Fatalf("Mul with reducible modulus %#02x: error = %v, want ErrReducibleModulus", m, err)
		}
		var modErr *gf256.ModulusError
		if !errors.As(err, &modErr) {
			t.Fatalf("Mul with reducible modulus %#02x: error %v is not a *ModulusError", m, err)
		}
		if modErr.Modulus != m {
			t.Fatalf("ModulusError.Modulus = %#02x, want %#02x", modErr.Modulus, m)
		}
		_, err = s.Inverse(0x01, m)
		if !errors.Is(err, gf256.ErrReducibleModulus) {
			t.Fatalf("Inverse with reducible modulus %#02x: error = %v, want ErrReducibleModulus", m, err)
		}
		if s.IsIrreducible(m) {
			t.Fatalf("IsIrreducible(%#02x) = true, want false", m)
		}
	}
}

func TestInverseZero(t *testing.T) {
	s := gf256.Service{}
	for _, m := range []byte{0x1B, 0x1D, 0x8D, 0x9F} {
		if _, err := s.Inverse(0x00, m); !errors.Is(err, gf256.ErrZeroElement) {
			t.Fatalf("Inverse(0x00, %#02x): error = %v, want ErrZeroElement", m, err)
		}
	}
}

// TestErrorStrings verifies the documented "gf256: " prefix convention.
func TestErrorStrings(t *testing.T) {
	s := gf256.Service{}
	_, err := s.Mul(0x01, 0x01, 0x1A)
	if err == nil || !strings.HasPrefix(err.Error(), "gf256: ") {
		t.Fatalf("Mul with reducible modulus: error = %v, want a \"gf256: \" prefixed error", err)
	}
	if !strings.HasPrefix(gf256.ErrReducibleModulus.Error(), "gf256: ") {
		t.Fatalf("ErrReducibleModulus = %q, want a \"gf256: \" prefix", gf256.ErrReducibleModulus)
	}
	_, err = s.Inverse(0x00, 0x1B)
	if err == nil || !strings.HasPrefix(err.Error(), "gf256: ") {
		t.Fatalf("Inverse(0): error = %v, want a \"gf256: \" prefixed error", err)
	}
	if !strings.HasPrefix(gf256.ErrZeroElement.Error(), "gf256: ") {
		t.Fatalf("ErrZeroElement = %q, want a \"gf256: \" prefix", gf256.ErrZeroElement)
	}
	_, err = s.Factor(nil)
	if err == nil || !strings.HasPrefix(err.Error(), "gf256: ") {
		t.Fatalf("Factor(0): error = %v, want a \"gf256: \" prefixed error", err)
	}
}
