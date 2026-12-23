package gf256_test

import (
	"bytes"
	"testing"

	"coursework/internal/gf256"
)

func TestFormat(t *testing.T) {
	s := gf256.Service{}
	tests := []struct {
		name string
		p    gf256.Polynomial
		want string
	}{
		{"zero", nil, "0"},
		{"zero bytes", gf256.Polynomial{0x00, 0x00}, "0"},
		{"one", gf256.Polynomial{0x01}, "1"},
		{"x", gf256.Polynomial{0x02}, "x"},
		{"x+1", gf256.Polynomial{0x03}, "x + 1"},
		{"x^2+1", gf256.Polynomial{0x05}, "x^2 + 1"},
		{"x^3", gf256.Polynomial{0x08}, "x^3"},
		{"x^8", gf256.ModulusPolynomial(0x00), "x^8"},
		{"AES polynomial", gf256.ModulusPolynomial(0x1B), "x^8 + x^4 + x^3 + x + 1"},
		{"x^16", gf256.Polynomial{0x00, 0x00, 0x01}, "x^16"},
		{"mixed", gf256.Polynomial{0xB6}, "x^7 + x^5 + x^4 + x^2 + x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.Format(tt.p); got != tt.want {
				t.Fatalf("Format(%v) = %q, want %q", tt.p, got, tt.want)
			}
		})
	}
}

func TestModulusPolynomial(t *testing.T) {
	for _, m := range []byte{0x00, 0x01, 0x1B, 0x8D, 0xFF} {
		got := gf256.ModulusPolynomial(m)
		want := gf256.Polynomial{m, 0x01}
		if !bytes.Equal(got, want) {
			t.Fatalf("ModulusPolynomial(%#02x) = % X, want % X", m, got, want)
		}
		if deg := polyDegree(got); deg != 8 {
			t.Fatalf("degree of ModulusPolynomial(%#02x) = %d, want 8", m, deg)
		}
	}
	got := gf256.Service{}.Format(gf256.ModulusPolynomial(0x1B))
	want := "x^8 + x^4 + x^3 + x + 1"
	if got != want {
		t.Fatalf("Format(ModulusPolynomial(0x1B)) = %q, want %q", got, want)
	}
}
