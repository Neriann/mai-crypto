package padding

import (
	"bytes"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	kinds := []struct {
		name string
		kind PaddingKind
	}{
		{"zeros", Zeros},
		{"ansi_x923", ANSIX923},
		{"pkcs7", PKCS7},
		{"iso_10126", ISO10126},
	}

	for _, tt := range kinds {
		t.Run(tt.name, func(t *testing.T) {
			p, err := NewPadding(tt.kind)
			if err != nil {
				t.Fatal(err)
			}

			for n := 0; n <= 24; n++ {
				src := make([]byte, n)
				for i := range src {
					src[i] = byte(0x41 + i)
				}

				padded, err := p.Pad(src, 8)
				if err != nil {
					t.Fatalf("Pad(%d): %v", n, err)
				}
				if len(padded)%8 != 0 {
					t.Fatalf("Pad(%d) length %d is not a multiple of 8", n, len(padded))
				}

				back, err := p.Unpad(padded, 8)
				if err != nil {
					t.Fatalf("Unpad(%d): %v", n, err)
				}
				if !bytes.Equal(back, src) {
					t.Fatalf("round-trip(%d) = %X, want %X", n, back, src)
				}
			}
		})
	}
}

func TestPatterns(t *testing.T) {
	src := []byte{1, 2, 3, 4, 5}

	t.Run("pkcs7", func(t *testing.T) {
		out, err := (pkcs7{}).Pad(src, 8)
		if err != nil {
			t.Fatal(err)
		}
		want := []byte{1, 2, 3, 4, 5, 3, 3, 3}
		if !bytes.Equal(out, want) {
			t.Fatalf("Pad = %X, want %X", out, want)
		}
	})

	t.Run("ansi_x923", func(t *testing.T) {
		out, err := (ansiX923{}).Pad(src, 8)
		if err != nil {
			t.Fatal(err)
		}
		want := []byte{1, 2, 3, 4, 5, 0, 0, 3}
		if !bytes.Equal(out, want) {
			t.Fatalf("Pad = %X, want %X", out, want)
		}
	})

	t.Run("iso_10126", func(t *testing.T) {
		out, err := (iso10126{}).Pad(src, 8)
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != 8 || out[7] != 3 {
			t.Fatalf("Pad = %X, want 8 bytes with last byte 3", out)
		}
	})

	t.Run("zeros", func(t *testing.T) {
		out, err := (zeros{}).Pad(src, 8)
		if err != nil {
			t.Fatal(err)
		}
		want := []byte{1, 2, 3, 4, 5, 0, 0, 0}
		if !bytes.Equal(out, want) {
			t.Fatalf("Pad = %X, want %X", out, want)
		}
	})
}

func TestAlignedInput(t *testing.T) {
	src := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	for _, kind := range []PaddingKind{ANSIX923, PKCS7, ISO10126} {
		p, err := NewPadding(kind)
		if err != nil {
			t.Fatal(err)
		}
		out, err := p.Pad(src, 8)
		if err != nil {
			t.Fatal(err)
		}
		if len(out) != 16 {
			t.Fatalf("kind %d: aligned input produced %d bytes, want 16", kind, len(out))
		}
	}

	out, err := (zeros{}).Pad(src, 8)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 8 {
		t.Fatalf("zeros: aligned input produced %d bytes, want 8", len(out))
	}
}

func TestUnpadErrors(t *testing.T) {
	tests := []struct {
		name string
		p    Padding
		src  []byte
		bs   int
	}{
		{"pkcs7-empty", pkcs7{}, nil, 8},
		{"pkcs7-partial", pkcs7{}, make([]byte, 7), 8},
		{"pkcs7-zero", pkcs7{}, append(make([]byte, 7), 0), 8},
		{"pkcs7-too-long", pkcs7{}, append(make([]byte, 7), 9), 8},
		{"pkcs7-inconsistent", pkcs7{}, []byte{1, 2, 3, 4, 5, 6, 2, 3}, 8},
		{"x923-empty", ansiX923{}, nil, 8},
		{"x923-partial", ansiX923{}, make([]byte, 7), 8},
		{"x923-zero", ansiX923{}, append(make([]byte, 7), 0), 8},
		{"x923-too-long", ansiX923{}, append(make([]byte, 7), 9), 8},
		{"x923-nonzero", ansiX923{}, []byte{1, 2, 3, 4, 5, 0, 1, 3}, 8},
		{"iso-empty", iso10126{}, nil, 8},
		{"iso-partial", iso10126{}, make([]byte, 7), 8},
		{"iso-zero", iso10126{}, append(make([]byte, 7), 0), 8},
		{"iso-too-long", iso10126{}, append(make([]byte, 7), 9), 8},
		{"zeros-partial", zeros{}, make([]byte, 7), 8},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := tt.p.Unpad(tt.src, tt.bs); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestBlockSizeErrors(t *testing.T) {
	for _, kind := range []PaddingKind{Zeros, ANSIX923, PKCS7, ISO10126} {
		p, err := NewPadding(kind)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Pad(nil, 0); err == nil {
			t.Fatalf("kind %d: Pad accepted block size 0", kind)
		}
		if _, err := p.Unpad(nil, -1); err == nil {
			t.Fatalf("kind %d: Unpad accepted block size -1", kind)
		}
	}

	for _, kind := range []PaddingKind{ANSIX923, PKCS7, ISO10126} {
		p, err := NewPadding(kind)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Pad(nil, 256); err == nil {
			t.Fatalf("kind %d: Pad accepted block size 256", kind)
		}
		if _, err := p.Unpad(nil, 256); err == nil {
			t.Fatalf("kind %d: Unpad accepted block size 256", kind)
		}
	}
}

func TestNewPaddingUnknown(t *testing.T) {
	if _, err := NewPadding(PaddingKind(99)); err == nil {
		t.Fatal("expected an error for an unknown padding kind")
	}
}

func TestPadDoesNotMutateSource(t *testing.T) {
	src := []byte{1, 2, 3}
	orig := append([]byte(nil), src...)

	for _, kind := range []PaddingKind{Zeros, ANSIX923, PKCS7, ISO10126} {
		p, err := NewPadding(kind)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Pad(src, 8); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(src, orig) {
			t.Fatalf("kind %d mutated the source: %X", kind, src)
		}
	}
}

func TestZerosStripsTrailingZeros(t *testing.T) {
	// This is the documented ambiguity of zero padding: a payload ending in
	// zero cannot be distinguished from the padding.
	src := []byte{1, 2, 0, 0, 0, 0, 0, 0}
	back, err := (zeros{}).Unpad(src, 8)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, []byte{1, 2}) {
		t.Fatalf("Unpad = %X, want 01 02", back)
	}
}

