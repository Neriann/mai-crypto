package deal

import (
	"bytes"
	"crypto/internal/des"
	"encoding/binary"
	"encoding/hex"
	"strconv"
	"sync"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func xorBlocks(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func manualSchedule(t *testing.T, master []byte) [][]byte {
	t.Helper()

	rounds := Rounds128
	if len(master) == KeySize256 {
		rounds = Rounds256
	}
	s := len(master) / 8

	fixed := des.New()
	if err := fixed.SetKey(fixedKey); err != nil {
		t.Fatal(err)
	}

	keys := make([][]byte, rounds)
	for i := 0; i < rounds; i++ {
		in := append([]byte(nil), master[(i%s)*8:(i%s+1)*8]...)
		if i > 0 {
			in = xorBlocks(in, keys[i-1])
		}
		if i >= s {
			var off [8]byte
			binary.BigEndian.PutUint64(off[:], uint64(1)<<(63-(i-s)))
			in = xorBlocks(in, off[:])
		}
		rk, err := fixed.Encrypt(in)
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = rk
	}
	return keys
}

func manualEncrypt(t *testing.T, keys [][]byte, block []byte) []byte {
	t.Helper()

	round := NewDESRound()
	left := append([]byte(nil), block[:8]...)
	right := append([]byte(nil), block[8:]...)

	for _, rk := range keys {
		e, err := round.Apply(left, rk)
		if err != nil {
			t.Fatal(err)
		}
		left, right = xorBlocks(e, right), left
	}
	return append(left, right...)
}

func manualDecrypt(t *testing.T, keys [][]byte, block []byte) []byte {
	t.Helper()

	round := NewDESRound()
	left := append([]byte(nil), block[:8]...)
	right := append([]byte(nil), block[8:]...)

	for i := len(keys) - 1; i >= 0; i-- {
		e, err := round.Apply(right, keys[i])
		if err != nil {
			t.Fatal(err)
		}
		left, right = right, xorBlocks(left, e)
	}
	return append(left, right...)
}

func TestKeySchedule(t *testing.T) {
	tests := []struct {
		name   string
		key    []byte
		rounds int
	}{
		{"DEAL-128", makeKey(KeySize128), Rounds128},
		{"DEAL-192", makeKey(KeySize192), Rounds192},
		{"DEAL-256", makeKey(KeySize256), Rounds256},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := (KeyExpander{}).ExpandKey(tt.key)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != tt.rounds {
				t.Fatalf("got %d round keys, want %d", len(got), tt.rounds)
			}
			for i, k := range got {
				if len(k) != 8 {
					t.Fatalf("round key %d has %d bytes, want 8", i+1, len(k))
				}
			}

			want := manualSchedule(t, tt.key)
			for i := range want {
				if !bytes.Equal(got[i], want[i]) {
					t.Fatalf("RK%d = %X, want %X", i+1, got[i], want[i])
				}
			}
		})
	}
}

func makeKey(n int) []byte {
	key := make([]byte, n)
	for i := range key {
		key[i] = byte(i)
	}
	return key
}

// TestIndependentVectors checks DEAL against vectors generated with an
// independent implementation: PyCryptodome's DES for the round function and
// key schedule, plus a direct implementation of the DEAL construction from
// Knudsen's report. This guards against self-consistent bugs in the Go code.
func TestIndependentVectors(t *testing.T) {
	vectors := []struct {
		name string
		key  string
		pt   string
		ct   string
	}{
		{
			name: "DEAL-128/A",
			key:  "000102030405060708090A0B0C0D0E0F",
			pt:   "000102030405060708090A0B0C0D0E0F",
			ct:   "47070F29F814C92B1AD7556FE98262FB",
		},
		{
			name: "DEAL-128/B",
			key:  "000102030405060708090A0B0C0D0E0F",
			pt:   "00000000000000000000000000000000",
			ct:   "34AF8D506CD6EE664C76A0E8AE9F6273",
		},
		{
			name: "DEAL-128/C",
			key:  "133457799BBCDFF11255F9E7911355BD",
			pt:   "0123456789ABCDEF0123456789ABCDEF",
			ct:   "6AF50035AFAF22176B2F2AE6222291E6",
		},
		{
			name: "DEAL-192/A",
			key:  "000102030405060708090A0B0C0D0E0F1011121314151617",
			pt:   "000102030405060708090A0B0C0D0E0F",
			ct:   "0F2DF43B7B28105FF2B9F3BAE0694924",
		},
		{
			name: "DEAL-192/B",
			key:  "133457799BBCDFF11255F9E7911355BD802F17DAAAC805CC",
			pt:   "0123456789ABCDEF0123456789ABCDEF",
			ct:   "4CA48F2EE2C6FD6ED60CA25AA5E0683B",
		},
		{
			name: "DEAL-256/A",
			key:  "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
			pt:   "000102030405060708090A0B0C0D0E0F",
			ct:   "5B9014B97FDC142A19B54E5107666FE9",
		},
		{
			name: "DEAL-256/B",
			key:  "133457799BBCDFF11255F9E7911355BD802F17DAAAC805CCFFEDCBA72233DDC0",
			pt:   "0123456789ABCDEF0123456789ABCDEF",
			ct:   "5FCCF482921C10209121830976483F53",
		},
	}

	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			c := New()
			if err := c.SetKey(mustHex(t, v.key)); err != nil {
				t.Fatal(err)
			}

			got, err := c.Encrypt(mustHex(t, v.pt))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, mustHex(t, v.ct)) {
				t.Fatalf("Encrypt = %X, want %s", got, v.ct)
			}

			back, err := c.Decrypt(got)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(back, mustHex(t, v.pt)) {
				t.Fatalf("Decrypt = %X, want %s", back, v.pt)
			}
		})
	}
}

func TestRoundTripAndManual(t *testing.T) {
	for _, n := range []int{KeySize128, KeySize192, KeySize256} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			key := makeKey(n)
			block := make([]byte, BlockSize)
			for i := range block {
				block[i] = byte(0xA0 + i)
			}

			c := New()
			if err := c.SetKey(key); err != nil {
				t.Fatal(err)
			}

			ct, err := c.Encrypt(block)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(ct, block) {
				t.Fatal("ciphertext equals plaintext")
			}

			keys, err := (KeyExpander{}).ExpandKey(key)
			if err != nil {
				t.Fatal(err)
			}
			if want := manualEncrypt(t, keys, block); !bytes.Equal(ct, want) {
				t.Fatalf("Encrypt = %X, manual = %X", ct, want)
			}
			if want := manualDecrypt(t, keys, ct); !bytes.Equal(want, block) {
				t.Fatalf("manual decrypt = %X, want %X", want, block)
			}

			pt, err := c.Decrypt(ct)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pt, block) {
				t.Fatalf("Decrypt = %X, want %X", pt, block)
			}
		})
	}
}

func TestDESRoundAdapter(t *testing.T) {
	key := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF}
	half := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}

	c := des.New()
	if err := c.SetKey(key); err != nil {
		t.Fatal(err)
	}
	want, err := c.Encrypt(half)
	if err != nil {
		t.Fatal(err)
	}

	round := NewDESRound()
	got, err := round.Apply(half, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Apply = %X, want %X", got, want)
	}
}

func TestConcurrentEncrypt(t *testing.T) {
	c := New()
	if err := c.SetKey(makeKey(KeySize128)); err != nil {
		t.Fatal(err)
	}

	src := make([]byte, BlockSize)
	for i := range src {
		src[i] = byte(i)
	}
	want, err := c.Encrypt(src)
	if err != nil {
		t.Fatal(err)
	}

	const goroutines = 16
	var wg sync.WaitGroup
	errs := make(chan error, goroutines)

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := c.Encrypt(src)
			if err != nil {
				errs <- err
				return
			}
			if !bytes.Equal(got, want) {
				errs <- errMismatch
			}
		}()
	}

	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

var errMismatch = &mismatchError{}

type mismatchError struct{}

func (*mismatchError) Error() string { return "concurrent encryption produced a different block" }

func TestErrors(t *testing.T) {
	if BlockSize != 16 {
		t.Fatalf("BlockSize = %d, want 16", BlockSize)
	}

	c := New()
	if c.BlockSize() != BlockSize {
		t.Fatalf("BlockSize() = %d, want %d", c.BlockSize(), BlockSize)
	}
	if err := c.SetKey(make([]byte, 15)); err == nil {
		t.Fatal("expected an error for a short key")
	}
	if err := c.SetKey(make([]byte, 20)); err == nil {
		t.Fatal("expected an error for an invalid key size")
	}
	if err := c.SetKey(makeKey(KeySize128)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Encrypt(make([]byte, 15)); err == nil {
		t.Fatal("expected an error for a short block")
	}
	if _, err := c.Decrypt(make([]byte, 17)); err == nil {
		t.Fatal("expected an error for a long block")
	}

	round := NewDESRound()
	if _, err := round.Apply(make([]byte, 7), make([]byte, 8)); err == nil {
		t.Fatal("expected an error for a short round input")
	}
	if _, err := round.Apply(make([]byte, 8), make([]byte, 7)); err == nil {
		t.Fatal("expected an error for a short round key")
	}
}
