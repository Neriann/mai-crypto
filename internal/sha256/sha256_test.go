package sha256_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"coursework/internal/sha256"
)

func TestKnownAnswers(t *testing.T) {
	tests := []struct{ name, input, want string }{
		{"empty", "", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
		{"abc", "abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
		{"multiblock", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
		{"million", strings.Repeat("a", 1000000), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fmt.Sprintf("%x", sha256.Sum([]byte(tt.input))); got != tt.want {
				t.Fatalf("Sum = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestIncremental(t *testing.T) {
	for _, length := range []int{0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 4097} {
		data := make([]byte, length)
		for i := range data {
			data[i] = byte(i*37 + 11)
		}
		want := sha256.Sum(data)
		for _, chunk := range []int{1, 63, 64, 65, 0} {
			t.Run(fmt.Sprintf("length=%d/chunk=%d", length, chunk), func(t *testing.T) {
				d := sha256.New()
				state := uint32(12345)
				for offset := 0; offset < len(data); {
					n := chunk
					if n == 0 {
						state = state*1664525 + 1013904223
						n = int(state%131) + 1
					}
					n = min(n, len(data)-offset)
					if written, err := d.Write(data[offset : offset+n]); written != n || err != nil {
						t.Fatalf("Write = %d, %v", written, err)
					}
					offset += n
					// Intermediate sums must not disturb buffered data or chaining state.
					partial := sha256.Sum(data[:offset])
					if !bytes.Equal(d.Sum(nil), partial[:]) {
						t.Fatal("intermediate Sum mismatch")
					}
				}
				if !bytes.Equal(d.Sum(nil), want[:]) {
					t.Fatal("incremental digest mismatch")
				}
			})
		}
	}
}

func TestDigestReuse(t *testing.T) {
	d := sha256.New()
	if d.Size() != 32 || d.BlockSize() != 64 || sha256.Size != 32 || sha256.BlockSize != 64 {
		t.Fatal("incorrect sizes")
	}
	for _, input := range []string{"abc", "", strings.Repeat("x", 129)} {
		d.Reset()
		for _, empty := range [][]byte{nil, {}} {
			if n, err := d.Write(empty); n != 0 || err != nil {
				t.Fatalf("empty Write = %d, %v", n, err)
			}
		}
		d.Write([]byte(input))
		want := sha256.Sum([]byte(input))
		prefix := make([]byte, 3, 100)
		copy(prefix, "pre")
		got := d.Sum(prefix)
		if string(prefix) != "pre" || !bytes.Equal(got, append([]byte("pre"), want[:]...)) {
			t.Fatal("prefixed Sum mismatch")
		}
		if !bytes.Equal(d.Sum(nil), want[:]) {
			t.Fatal("Sum changed state")
		}
		d.Write([]byte("suffix"))
		continued := sha256.Sum([]byte(input + "suffix"))
		if !bytes.Equal(d.Sum(nil), continued[:]) {
			t.Fatal("Write after Sum mismatch")
		}
	}
}
