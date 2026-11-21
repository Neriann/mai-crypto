package modes

import (
	"bytes"
	"testing"
)

type addCipher struct {
	bs int
}

func (a addCipher) SetKey([]byte) error { return nil }
func (a addCipher) BlockSize() int      { return a.bs }

func (a addCipher) Encrypt(b []byte) ([]byte, error) {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] + 1
	}
	return out, nil
}

func (a addCipher) Decrypt(b []byte) ([]byte, error) {
	out := make([]byte, len(b))
	for i := range b {
		out[i] = b[i] - 1
	}
	return out, nil
}

func twoBlocks(a, b byte) []byte {
	return append(bytes.Repeat([]byte{a}, 8), bytes.Repeat([]byte{b}, 8)...)
}

func rdZero() rd {
	return rd{
		delta1: make([]byte, 8),
		delta2: append(make([]byte, 7), 1),
	}
}

func TestModeProperties(t *testing.T) {
	cases := []struct {
		name    string
		mode    Mode
		ivSize  int
		padding bool
	}{
		{"ecb", ecb{}, 0, true},
		{"cbc", cbc{}, 8, true},
		{"pcbc", pcbc{}, 8, true},
		{"cfb", cfb{}, 8, false},
		{"ofb", ofb{}, 8, false},
		{"ctr", ctr{}, 8, false},
		{"rd", rdZero(), 0, false},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.mode.IVSize(8); got != tt.ivSize {
				t.Fatalf("IVSize = %d, want %d", got, tt.ivSize)
			}
			if got := tt.mode.NeedsPadding(); got != tt.padding {
				t.Fatalf("NeedsPadding = %v, want %v", got, tt.padding)
			}
		})
	}
}

func TestKnownCiphertexts(t *testing.T) {
	bc := addCipher{bs: 8}
	src := twoBlocks(0x10, 0x20)
	iv := make([]byte, 8)

	cases := []struct {
		name string
		mode Mode
		iv   []byte
		want []byte
	}{
		{"ecb", ecb{}, nil, twoBlocks(0x11, 0x21)},
		{"cbc", cbc{}, iv, twoBlocks(0x11, 0x32)},
		{"pcbc", pcbc{}, iv, twoBlocks(0x11, 0x22)},
		{"cfb", cfb{}, iv, twoBlocks(0x11, 0x32)},
		{"ofb", ofb{}, iv, twoBlocks(0x11, 0x22)},
		{"ctr", ctr{}, iv, append(bytes.Repeat([]byte{0x11}, 8), append(bytes.Repeat([]byte{0x21}, 7), 0x22)...)},
		{"rd", rdZero(), nil, append(bytes.Repeat([]byte{0x11}, 8), append(bytes.Repeat([]byte{0x21}, 7), 0x22)...)},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			dst := make([]byte, len(src))
			if err := tt.mode.Encrypt(bc, tt.iv, dst, src); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(dst, tt.want) {
				t.Fatalf("Encrypt = %X, want %X", dst, tt.want)
			}

			back := make([]byte, len(dst))
			if err := tt.mode.Decrypt(bc, tt.iv, back, dst); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(back, src) {
				t.Fatalf("Decrypt = %X, want %X", back, src)
			}
		})
	}
}

func TestStreamModesPartial(t *testing.T) {
	bc := addCipher{bs: 8}
	iv := make([]byte, 8)
	src := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	for _, mode := range []Mode{cfb{}, ofb{}, ctr{}, rdZero()} {
		dst := make([]byte, len(src))
		if err := mode.Encrypt(bc, ivFor(mode, iv), dst, src); err != nil {
			t.Fatal(err)
		}
		back := make([]byte, len(src))
		if err := mode.Decrypt(bc, ivFor(mode, iv), back, dst); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(back, src) {
			t.Fatalf("%T partial round-trip = %X, want %X", mode, back, src)
		}
	}
}

func ivFor(mode Mode, iv []byte) []byte {
	if mode.IVSize(8) == 0 {
		return nil
	}
	return iv
}

func TestBlockModesRejectPartial(t *testing.T) {
	bc := addCipher{bs: 8}
	iv := make([]byte, 8)
	src := make([]byte, 12)
	dst := make([]byte, len(src))

	for _, mode := range []Mode{ecb{}, cbc{}, pcbc{}} {
		if err := mode.Encrypt(bc, ivFor(mode, iv), dst, src); err == nil {
			t.Fatalf("%T accepted a partial block", mode)
		}
		if err := mode.Decrypt(bc, ivFor(mode, iv), dst, src); err == nil {
			t.Fatalf("%T accepted a partial block", mode)
		}
	}
}

func TestInPlace(t *testing.T) {
	bc := addCipher{bs: 8}
	iv := make([]byte, 8)
	src := twoBlocks(0x10, 0x20)

	for _, mode := range []Mode{ecb{}, cbc{}, pcbc{}, cfb{}, ofb{}, ctr{}, rdZero()} {
		buf := append([]byte(nil), src...)
		if err := mode.Encrypt(bc, ivFor(mode, iv), buf, buf); err != nil {
			t.Fatalf("%T Encrypt: %v", mode, err)
		}
		if err := mode.Decrypt(bc, ivFor(mode, iv), buf, buf); err != nil {
			t.Fatalf("%T Decrypt: %v", mode, err)
		}
		if !bytes.Equal(buf, src) {
			t.Fatalf("%T in-place round-trip = %X, want %X", mode, buf, src)
		}
	}
}

func TestInvalidArguments(t *testing.T) {
	bc := addCipher{bs: 8}
	src := make([]byte, 8)
	dst := make([]byte, 8)

	for _, mode := range []Mode{cbc{}, pcbc{}, cfb{}, ofb{}, ctr{}} {
		if err := mode.Encrypt(bc, make([]byte, 7), dst, src); err == nil {
			t.Fatalf("%T accepted a short IV", mode)
		}
	}
	if err := (ecb{}).Encrypt(bc, nil, make([]byte, 7), src); err == nil {
		t.Fatal("ecb accepted a short destination")
	}
	if err := rdZero().Encrypt(bc, make([]byte, 8), dst, src); err == nil {
		t.Fatal("rd accepted a non-empty IV")
	}
	if err := (rd{delta1: make([]byte, 7), delta2: make([]byte, 8)}).Encrypt(bc, nil, dst, src); err == nil {
		t.Fatal("rd accepted a short delta1")
	}
	if err := (rd{delta1: make([]byte, 8), delta2: make([]byte, 7)}).Encrypt(bc, nil, dst, src); err == nil {
		t.Fatal("rd accepted a short delta2")
	}
}

func TestNewMode(t *testing.T) {
	kinds := []ModeKind{ECB, CBC, PCBC, CFB, OFB, CTR}
	for _, kind := range kinds {
		m, err := NewMode(kind)
		if err != nil {
			t.Fatalf("NewMode(%d): %v", kind, err)
		}
		if m == nil {
			t.Fatalf("NewMode(%d) returned nil", kind)
		}
	}

	m, err := NewMode(RandomDelta, make([]byte, 8), append(make([]byte, 7), 1))
	if err != nil {
		t.Fatal(err)
	}
	if m == nil {
		t.Fatal("NewMode(RandomDelta) returned nil")
	}

	if _, err := NewMode(RandomDelta); err == nil {
		t.Fatal("NewMode(RandomDelta) without deltas should fail")
	}
	if _, err := NewMode(RandomDelta, make([]byte, 8)); err == nil {
		t.Fatal("NewMode(RandomDelta) with one delta should fail")
	}
	if _, err := NewMode(ModeKind(99)); err == nil {
		t.Fatal("NewMode accepted an unknown kind")
	}
}

func TestDeltaArithmetic(t *testing.T) {
	tests := []struct {
		delta1 []byte
		delta2 []byte
		index  uint64
		want   []byte
	}{
		{[]byte{0x00, 0x00}, []byte{0x00, 0x01}, 0, []byte{0x00, 0x00}},
		{[]byte{0x00, 0x00}, []byte{0x00, 0x01}, 1, []byte{0x00, 0x01}},
		{[]byte{0x00, 0xFF}, []byte{0x00, 0x01}, 1, []byte{0x01, 0x00}},
		{[]byte{0xFF, 0xFF}, []byte{0x00, 0x01}, 1, []byte{0x00, 0x00}},
		{[]byte{0xFF, 0xFF}, []byte{0x00, 0x01}, 0x0102, []byte{0x01, 0x01}},
	}
	for _, tt := range tests {
		got := deltaAt(tt.delta1, tt.delta2, tt.index)
		if !bytes.Equal(got, tt.want) {
			t.Fatalf("deltaAt(%X, %X, %d) = %X, want %X",
				tt.delta1, tt.delta2, tt.index, got, tt.want)
		}
	}

	// deltaAt must not modify its inputs.
	d1 := []byte{0x10, 0x20}
	d2 := []byte{0x00, 0x01}
	_ = deltaAt(d1, d2, 99)
	if !bytes.Equal(d1, []byte{0x10, 0x20}) || !bytes.Equal(d2, []byte{0x00, 0x01}) {
		t.Fatal("deltaAt mutated its inputs")
	}

	if got := oneDelta(4); !bytes.Equal(got, []byte{0x00, 0x00, 0x00, 0x01}) {
		t.Fatalf("oneDelta(4) = %X, want 00000001", got)
	}

	dst := []byte{0xAA, 0xBB}
	addDelta(dst, make([]byte, len(dst)))
	if !bytes.Equal(dst, []byte{0xAA, 0xBB}) {
		t.Fatalf("addDelta with zero changed %X", dst)
	}
}

func TestCTRIsRandomDelta(t *testing.T) {
	bc := addCipher{bs: 8}
	iv := []byte{0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0}
	r := rd{delta1: iv, delta2: oneDelta(8)}
	src := []byte{
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
		0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
		0x10, 0x11, 0x12,
	}

	ctrOut := make([]byte, len(src))
	if err := (ctr{}).Encrypt(bc, iv, ctrOut, src); err != nil {
		t.Fatal(err)
	}
	rdOut := make([]byte, len(src))
	if err := r.Encrypt(bc, nil, rdOut, src); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ctrOut, rdOut) {
		t.Fatalf("CTR = %X, RD(delta2=1) = %X", ctrOut, rdOut)
	}

	back := make([]byte, len(src))
	if err := r.Decrypt(bc, nil, back, ctrOut); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, src) {
		t.Fatalf("RD decrypt of CTR output = %X, want %X", back, src)
	}
}

func TestParallelModes(t *testing.T) {
	bc := addCipher{bs: 8}
	iv := make([]byte, 8)
	src := make([]byte, 8*32)
	for i := range src {
		src[i] = byte(i)
	}

	for _, mode := range []Mode{ecb{}, cbc{}, cfb{}, ctr{}, rdZero()} {
		pm, ok := mode.(ParallelMode)
		if !ok {
			t.Fatalf("%T does not implement ParallelMode", mode)
		}

		want := make([]byte, len(src))
		if err := mode.Encrypt(bc, ivFor(mode, iv), want, src); err != nil {
			t.Fatal(err)
		}

		for _, workers := range []int{1, 2, 4, 16} {
			got := make([]byte, len(src))
			if err := pm.EncryptParallel(bc, ivFor(mode, iv), got, src, workers); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("%T parallel encryption (workers=%d) differs", mode, workers)
			}

			back := make([]byte, len(src))
			if err := pm.DecryptParallel(bc, ivFor(mode, iv), back, got, workers); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(back, src) {
				t.Fatalf("%T parallel decryption (workers=%d) differs", mode, workers)
			}
		}
	}
}

func TestParallelPartialCTR(t *testing.T) {
	bc := addCipher{bs: 8}
	iv := make([]byte, 8)
	src := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}

	dst := make([]byte, len(src))
	if err := (ctr{}).EncryptParallel(bc, iv, dst, src, 4); err != nil {
		t.Fatal(err)
	}
	back := make([]byte, len(src))
	if err := (ctr{}).DecryptParallel(bc, iv, back, dst, 4); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, src) {
		t.Fatalf("partial parallel CTR = %X, want %X", back, src)
	}
}

func TestParallelDecryptInPlace(t *testing.T) {
	bc := addCipher{bs: 8}
	iv := make([]byte, 8)

	cases := []struct {
		name string
		mode Mode
		src  []byte
	}{
		{"cbc", cbc{}, bytes.Repeat([]byte{0x42}, 8*16)},
		{"cfb-full", cfb{}, bytes.Repeat([]byte{0x43}, 8*16)},
		{"cfb-partial", cfb{}, []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			pm := tt.mode.(ParallelMode)

			ct := make([]byte, len(tt.src))
			if err := tt.mode.Encrypt(bc, iv, ct, tt.src); err != nil {
				t.Fatal(err)
			}

			buf := append([]byte(nil), ct...)
			if err := pm.DecryptParallel(bc, iv, buf, buf, 4); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buf, tt.src) {
				t.Fatalf("in-place parallel decrypt = %X, want %X", buf, tt.src)
			}
		})
	}
}

func TestParallelRandomDelta(t *testing.T) {
	bc := addCipher{bs: 8}
	r := rd{
		delta1: []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF},
		delta2: []byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x03},
	}
	src := make([]byte, 8*20+5)
	for i := range src {
		src[i] = byte(i*7 + 3)
	}

	want := make([]byte, len(src))
	if err := r.Encrypt(bc, nil, want, src); err != nil {
		t.Fatal(err)
	}

	for _, workers := range []int{1, 2, 3, 4, 8} {
		got := make([]byte, len(src))
		if err := r.EncryptParallel(bc, nil, got, src, workers); err != nil {
			t.Fatalf("workers=%d: %v", workers, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("workers=%d: parallel RD ciphertext differs", workers)
		}

		back := make([]byte, len(src))
		if err := r.DecryptParallel(bc, nil, back, got, workers); err != nil {
			t.Fatalf("workers=%d: %v", workers, err)
		}
		if !bytes.Equal(back, src) {
			t.Fatalf("workers=%d: parallel RD round-trip differs", workers)
		}
	}
}

func TestRandomDeltaExtra(t *testing.T) {
	d1 := make([]byte, 8)
	d2 := append(make([]byte, 7), 1)
	m, err := NewMode(RandomDelta, d1, d2, 42) // non-[]byte extras are ignored
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.(rd); !ok {
		t.Fatalf("NewMode(RandomDelta) returned %T, want rd", m)
	}

	if _, err := newRandomDelta(make([]byte, 8), make([]byte, 8), make([]byte, 8)); err == nil {
		t.Fatal("expected an error for three deltas")
	}
}
