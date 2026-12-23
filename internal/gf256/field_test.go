package gf256_test

import (
	"errors"
	"math/rand"
	"sync"
	"testing"

	"coursework/internal/gf256"
)

func TestNewFieldKnownValues(t *testing.T) {
	f, err := gf256.NewField(0x1B)
	if err != nil {
		t.Fatalf("NewField(0x1B) returned error: %v", err)
	}
	if got := f.Modulus(); got != 0x1B {
		t.Fatalf("Modulus() = %#02x, want 0x1B", got)
	}
	tests := []struct {
		name string
		got  byte
		want byte
	}{
		{"Add(0x57, 0x83)", f.Add(0x57, 0x83), 0xD4},
		{"Mul(0x57, 0x83)", f.Mul(0x57, 0x83), 0xC1},
		{"Mul(0x57, 0x13)", f.Mul(0x57, 0x13), 0xFE},
		{"Inverse(0x53)", f.Inverse(0x53), 0xCA},
		{"Inverse(0x00)", f.Inverse(0x00), 0x00},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %#02x, want %#02x", tt.name, tt.got, tt.want)
		}
	}
	s := gf256.Service{}
	for a := 0; a < 256; a++ {
		for b := 0; b < 256; b++ {
			want, err := s.Mul(byte(a), byte(b), 0x1B)
			if err != nil {
				t.Fatalf("Service.Mul(%#02x, %#02x, 0x1B) returned error: %v", a, b, err)
			}
			if got := f.Mul(byte(a), byte(b)); got != want {
				t.Fatalf("Field.Mul(%#02x, %#02x) = %#02x, want %#02x", a, b, got, want)
			}
		}
	}
	for a := 0; a < 256; a++ {
		if got := f.Mul(byte(a), f.Inverse(byte(a))); a != 0 && got != 0x01 {
			t.Fatalf("a*Inverse(a) = %#02x for a = %#02x, want 0x01", got, a)
		}
	}
}

func TestNewFieldAllIrreducibleModuli(t *testing.T) {
	for _, m := range expectedIrreducibleModuli {
		f, err := gf256.NewField(m)
		if err != nil {
			t.Fatalf("NewField(%#02x) returned error: %v", m, err)
		}
		if got := f.Modulus(); got != m {
			t.Fatalf("Modulus() = %#02x for modulus %#02x", got, m)
		}
		if f.Inverse(0) != 0 {
			t.Fatalf("Inverse(0) != 0 for modulus %#02x", m)
		}
		for a := 1; a < 256; a++ {
			if got := f.Mul(byte(a), f.Inverse(byte(a))); got != 0x01 {
				t.Fatalf("a*Inverse(a) = %#02x for a = %#02x, modulus %#02x", got, a, m)
			}
		}
	}
}

func TestNewFieldErrors(t *testing.T) {
	for _, m := range []byte{0x00, 0x1A, 0x1C, 0x99} {
		f, err := gf256.NewField(m)
		if f != nil {
			t.Fatalf("NewField(%#02x) returned a non-nil field, want nil", m)
		}
		if !errors.Is(err, gf256.ErrReducibleModulus) {
			t.Fatalf("NewField(%#02x): error = %v, want ErrReducibleModulus", m, err)
		}
		var modErr *gf256.ModulusError
		if !errors.As(err, &modErr) || modErr.Modulus != m {
			t.Fatalf("NewField(%#02x): error %v is not a *ModulusError for that modulus", m, err)
		}
	}
}

func TestFieldConcurrent(t *testing.T) {
	f, err := gf256.NewField(0x8D)
	if err != nil {
		t.Fatalf("NewField(0x8D) returned error: %v", err)
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(seed int64) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(seed))
			for i := 0; i < 1000; i++ {
				a := byte(rng.Intn(256))
				b := byte(rng.Intn(256))
				if got := f.Add(a, b); got != a^b {
					t.Errorf("Add(%#02x, %#02x) = %#02x, want %#02x", a, b, got, a^b)
				}
				ab := f.Mul(a, b)
				if ba := f.Mul(b, a); ba != ab {
					t.Errorf("Mul is not commutative for %#02x and %#02x", a, b)
				}
				if a == 0 {
					if got := f.Inverse(a); got != 0 {
						t.Errorf("Inverse(0) = %#02x, want 0", got)
					}
					continue
				}
				if got := f.Mul(a, f.Inverse(a)); got != 0x01 {
					t.Errorf("a*Inverse(a) = %#02x for a = %#02x, want 0x01", got, a)
				}
			}
		}(int64(g) + 1)
	}
	wg.Wait()
}
