package bitperm

import (
	"bytes"
	"testing"
)

func TestPermuteIdentity(t *testing.T) {
	data := []byte{0x80, 0x01, 0xAA, 0x55}
	table := make([]int, 8*len(data))
	for i := range table {
		table[i] = i + 1
	}

	got, err := Permute(data, table, MSBFirst, OneBased)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("identity permutation = %X, want %X", got, data)
	}
}

func TestPermuteSingleBit(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		tab  []int
		ord  BitOrder
		base IndexBase
		want []byte
	}{
		{"msb-to-msb", []byte{0x80}, []int{1}, MSBFirst, OneBased, []byte{0x80}},
		{"lsb-to-msb", []byte{0x01}, []int{8}, MSBFirst, OneBased, []byte{0x80}},
		{"msb-to-lsb", []byte{0x80}, []int{8}, LSBFirst, OneBased, []byte{0x01}},
		{"zero-based", []byte{0x01}, []int{0}, LSBFirst, ZeroBased, []byte{0x01}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Permute(tt.data, tt.tab, tt.ord, tt.base)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, tt.want) {
				t.Fatalf("Permute = %X, want %X", got, tt.want)
			}
		})
	}
}

func TestPermuteReverse(t *testing.T) {
	data := []byte{0xF0}
	table := []int{8, 7, 6, 5, 4, 3, 2, 1}

	got, err := Permute(data, table, MSBFirst, OneBased)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, []byte{0x0F}) {
		t.Fatalf("reversed bits = %X, want 0F", got)
	}
}

func TestPermuteInvalidIndex(t *testing.T) {
	if _, err := Permute([]byte{0}, []int{9}, MSBFirst, OneBased); err == nil {
		t.Fatal("expected error for an out-of-range bit index")
	}
	if _, err := Permute([]byte{0}, []int{0}, MSBFirst, OneBased); err == nil {
		t.Fatal("expected error for a zero one-based index")
	}
}

func TestCycleLeft28(t *testing.T) {
	tests := []struct {
		val  uint64
		k    int
		want uint64
	}{
		{1, 1, 2},
		{0x08000000, 1, 1},
		{0x0FFFFFFF, 1, 0x0FFFFFFF},
		{0x12345678 & 0x0FFFFFFF, 4, ((0x12345678&0x0FFFFFFF)<<4 | (0x12345678&0x0FFFFFFF)>>24) & 0x0FFFFFFF},
	}
	for _, tt := range tests {
		if got := CycleLeft28(tt.val, tt.k); got != tt.want {
			t.Fatalf("CycleLeft28(%X, %d) = %X, want %X", tt.val, tt.k, got, tt.want)
		}
	}
}

func TestPermuteUInt64Identity(t *testing.T) {
	table := make([]int, 64)
	for i := range table {
		table[i] = i + 1
	}

	got, err := PermuteUInt64(0x0123456789ABCDEF, 64, table)
	if err != nil {
		t.Fatal(err)
	}
	if got != 0x0123456789ABCDEF {
		t.Fatalf("identity = %016X, want 0123456789ABCDEF", got)
	}
}

func TestPermuteUInt64ReversesByte(t *testing.T) {
	table := []int{8, 7, 6, 5, 4, 3, 2, 1}

	got, err := PermuteUInt64(0xF0, 8, table)
	if err != nil {
		t.Fatal(err)
	}
	if got != 0x0F {
		t.Fatalf("bit reversal = %X, want 0F", got)
	}
}

func TestPermuteUInt64Errors(t *testing.T) {
	if _, err := PermuteUInt64(0, 0, []int{1}); err == nil {
		t.Fatal("expected error for zero width")
	}
	if _, err := PermuteUInt64(0, 65, []int{1}); err == nil {
		t.Fatal("expected error for width > 64")
	}
	if _, err := PermuteUInt64(0, 8, []int{9}); err == nil {
		t.Fatal("expected error for an out-of-range table value")
	}
}

func TestKnownPermutationWidths(t *testing.T) {
	pc1, err := PermutePC1(0x0123456789ABCDEF)
	if err != nil {
		t.Fatal(err)
	}
	if pc1>>56 != 0 {
		t.Fatalf("PC1 result %X does not fit in 56 bits", pc1)
	}

	pc2, err := PermutePC2(pc1)
	if err != nil {
		t.Fatal(err)
	}
	if pc2>>48 != 0 {
		t.Fatalf("PC2 result %X does not fit in 48 bits", pc2)
	}

	e, err := ExpandPermute(0xF0AAF0AA)
	if err != nil {
		t.Fatal(err)
	}
	if e>>48 != 0 {
		t.Fatalf("E result %X does not fit in 48 bits", e)
	}
}
