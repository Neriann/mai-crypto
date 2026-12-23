package kdf_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"coursework/internal/kdf"
)

func sequence(start, length int) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = byte(start + i)
	}
	return out
}

func TestRFC5869(t *testing.T) {
	tests := []struct {
		name            string
		ikm, salt, info []byte
		length          int
		prk, okm        string
	}{
		{"case1", bytes.Repeat([]byte{0x0b}, 22), sequence(0, 13), sequence(0xf0, 10), 42,
			"077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
			"3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"},
		{"case2", sequence(0, 80), sequence(0x60, 80), sequence(0xb0, 80), 82,
			"06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
			"b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"},
		{"case3", bytes.Repeat([]byte{0x0b}, 22), nil, nil, 42,
			"19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
			"8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prk := kdf.Extract(tt.salt, tt.ikm)
			if got := fmt.Sprintf("%x", prk); got != tt.prk {
				t.Fatalf("Extract = %s, want %s", got, tt.prk)
			}
			expanded, err := kdf.Expand(prk[:], tt.info, tt.length)
			if err != nil || fmt.Sprintf("%x", expanded) != tt.okm {
				t.Fatalf("Expand = %x, %v; want %s", expanded, err, tt.okm)
			}
			for i := 0; i < 2; i++ {
				got, err := kdf.HKDF(tt.ikm, tt.salt, tt.info, tt.length)
				if err != nil || !bytes.Equal(got, expanded) {
					t.Fatalf("HKDF = %x, %v", got, err)
				}
			}
		})
	}
}

func TestHMACRFC4231(t *testing.T) {
	tests := []struct {
		name      string
		key, data []byte
		want      string
	}{
		{"case1", bytes.Repeat([]byte{0x0b}, 20), []byte("Hi There"), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
		{"case2", []byte("Jefe"), []byte("what do ya want for nothing?"), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
		{"long key", bytes.Repeat([]byte{0xaa}, 131), []byte("Test Using Larger Than Block-Size Key - Hash Key First"), "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fmt.Sprintf("%x", kdf.HMAC(tt.key, tt.data)); got != tt.want {
				t.Fatalf("HMAC = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestEmptySalt(t *testing.T) {
	ikm := []byte("input key material")
	want := kdf.Extract(make([]byte, 32), ikm)
	for _, salt := range [][]byte{nil, {}} {
		if got := kdf.Extract(salt, ikm); got != want {
			t.Fatal("empty salt differs from zero salt")
		}
	}
}

func TestLengths(t *testing.T) {
	for _, length := range []int{-1, 0, 1, 31, 32, 33, 255 * 32, 255*32 + 1} {
		t.Run(fmt.Sprint(length), func(t *testing.T) {
			for _, derive := range []struct {
				name string
				fn   func(int) ([]byte, error)
			}{
				{"Expand", func(n int) ([]byte, error) { return kdf.Expand([]byte("key"), []byte("info"), n) }},
				{"HKDF", func(n int) ([]byte, error) { return kdf.HKDF([]byte("key"), nil, []byte("info"), n) }},
			} {
				got, err := derive.fn(length)
				if length < 0 || length > 255*32 {
					if err == nil || !strings.HasPrefix(err.Error(), "kdf: ") || got != nil {
						t.Fatalf("%s = %x, %v; want length error", derive.name, got, err)
					}
					continue
				}
				if err != nil || len(got) != length || got == nil {
					t.Fatalf("%s length = %d, error = %v", derive.name, len(got), err)
				}
				again, err := derive.fn(length)
				if err != nil || !bytes.Equal(got, again) {
					t.Fatal("nondeterministic derivation")
				}
				if length > 0 {
					shorter, err := derive.fn(length - 1)
					if err != nil || !bytes.Equal(shorter, got[:length-1]) {
						t.Fatal("output prefix mismatch")
					}
				}
			}
		})
	}
}
