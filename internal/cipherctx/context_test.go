package cipherctx

import (
	"bytes"
	"crypto/internal/deal"
	"crypto/internal/des"
	"crypto/internal/modes"
	"crypto/internal/padding"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func testKey(n int) []byte {
	key := make([]byte, n)
	for i := range key {
		key[i] = byte(0x10 + i)
	}
	return key
}

func testData(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(0x41 + i%26)
	}
	return data
}

func modeIV(kind modes.ModeKind, blockSize int) []byte {
	if kind == modes.ECB || kind == modes.RandomDelta {
		return nil
	}
	return make([]byte, blockSize)
}

func modeExtra(kind modes.ModeKind, blockSize int) []any {
	if kind == modes.RandomDelta {
		return []any{
			make([]byte, blockSize),
			append(make([]byte, blockSize-1), 1),
		}
	}
	return nil
}

func TestDESAllModesAndPaddings(t *testing.T) {
	key := testKey(des.KeySize)
	blockSize := des.BlockSize
	lengths := []int{0, 1, 7, 8, 9, 16, 23}

	for _, modeKind := range []modes.ModeKind{
		modes.ECB, modes.CBC, modes.PCBC, modes.CFB,
		modes.OFB, modes.CTR, modes.RandomDelta,
	} {
		for _, padKind := range []padding.PaddingKind{
			padding.Zeros, padding.ANSIX923, padding.PKCS7, padding.ISO10126,
		} {
			name := modeName(modeKind) + "/" + padName(padKind)
			t.Run(name, func(t *testing.T) {
				ctx, err := NewCipherContext(
					key,
					des.New(),
					modeKind,
					padKind,
					modeIV(modeKind, blockSize),
					modeExtra(modeKind, blockSize)...,
				)
				if err != nil {
					t.Fatal(err)
				}

				for _, n := range lengths {
					src := testData(n)
					ct, err := ctx.Encrypt(src)
					if err != nil {
						t.Fatalf("Encrypt(%d): %v", n, err)
					}
					pt, err := ctx.Decrypt(ct)
					if err != nil {
						t.Fatalf("Decrypt(%d): %v", n, err)
					}
					if !bytes.Equal(pt, src) {
						t.Fatalf("length %d: round-trip = %X, want %X", n, pt, src)
					}
				}
			})
		}
	}
}

func TestDEALAllModes(t *testing.T) {
	key := testKey(deal.KeySize128)
	blockSize := deal.BlockSize
	lengths := []int{0, 1, 15, 16, 17, 32, 47}

	for _, modeKind := range []modes.ModeKind{
		modes.ECB, modes.CBC, modes.PCBC, modes.CFB,
		modes.OFB, modes.CTR, modes.RandomDelta,
	} {
		t.Run(modeName(modeKind), func(t *testing.T) {
			ctx, err := NewCipherContext(
				key,
				deal.New(),
				modeKind,
				padding.PKCS7,
				modeIV(modeKind, blockSize),
				modeExtra(modeKind, blockSize)...,
			)
			if err != nil {
				t.Fatal(err)
			}

			for _, n := range lengths {
				src := testData(n)
				ct, err := ctx.Encrypt(src)
				if err != nil {
					t.Fatalf("Encrypt(%d): %v", n, err)
				}
				pt, err := ctx.Decrypt(ct)
				if err != nil {
					t.Fatalf("Decrypt(%d): %v", n, err)
				}
				if !bytes.Equal(pt, src) {
					t.Fatalf("length %d: round-trip = %X, want %X", n, pt, src)
				}
			}
		})
	}
}

func TestDEALKeySizes(t *testing.T) {
	for _, n := range []int{deal.KeySize128, deal.KeySize192, deal.KeySize256} {
		t.Run(modeName(modes.CBC)+"-"+strconv.Itoa(n), func(t *testing.T) {
			ctx, err := NewCipherContext(
				testKey(n),
				deal.New(),
				modes.CBC,
				padding.PKCS7,
				make([]byte, deal.BlockSize),
			)
			if err != nil {
				t.Fatal(err)
			}
			src := testData(100)
			ct, err := ctx.Encrypt(src)
			if err != nil {
				t.Fatal(err)
			}
			pt, err := ctx.Decrypt(ct)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pt, src) {
				t.Fatalf("round-trip = %X, want %X", pt, src)
			}
		})
	}
}

func TestConstructorErrors(t *testing.T) {
	key := testKey(des.KeySize)

	if _, err := NewCipherContext(key, des.New(), modes.CBC, padding.PKCS7, make([]byte, 7)); err == nil {
		t.Fatal("expected an IV length error")
	}
	if _, err := NewCipherContext(make([]byte, 7), des.New(), modes.ECB, padding.PKCS7, nil); err == nil {
		t.Fatal("expected a key length error")
	}
	if _, err := NewCipherContext(key, des.New(), modes.ModeKind(99), padding.PKCS7, nil); err == nil {
		t.Fatal("expected an unknown mode error")
	}
	if _, err := NewCipherContext(key, des.New(), modes.ECB, padding.PaddingKind(99), nil); err == nil {
		t.Fatal("expected an unknown padding error")
	}
	if _, err := NewCipherContext(key, des.New(), modes.RandomDelta, padding.PKCS7, nil); err == nil {
		t.Fatal("expected a missing-delta error")
	}
	if _, err := NewCipherContext(key, des.New(), modes.RandomDelta, padding.PKCS7, nil, make([]byte, 8)); err == nil {
		t.Fatal("expected a one-delta error")
	}
	if _, err := NewCipherContext(key, des.New(), modes.RandomDelta, padding.PKCS7, make([]byte, 8), make([]byte, 8), make([]byte, 8)); err == nil {
		t.Fatal("expected an IV length error for Random Delta")
	}
}

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "plain.bin")
	encPath := filepath.Join(dir, "cipher.bin")
	decPath := filepath.Join(dir, "plain.out")
	asyncPath := filepath.Join(dir, "cipher.async")
	asyncBack := filepath.Join(dir, "plain.async")

	src := testData(4096)
	if err := os.WriteFile(srcPath, src, 0o640); err != nil {
		t.Fatal(err)
	}

	ctx, err := NewCipherContext(
		testKey(des.KeySize),
		des.New(),
		modes.CBC,
		padding.PKCS7,
		make([]byte, des.BlockSize),
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := ctx.EncryptFile(srcPath, encPath); err != nil {
		t.Fatal(err)
	}
	enc, err := os.ReadFile(encPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(enc, src) {
		t.Fatal("the encrypted file equals the source")
	}

	if err := ctx.DecryptFile(encPath, decPath); err != nil {
		t.Fatal(err)
	}
	back, err := os.ReadFile(decPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, src) {
		t.Fatal("file round-trip mismatch")
	}

	if err := <-ctx.EncryptFileAsync(srcPath, asyncPath); err != nil {
		t.Fatal(err)
	}
	if err := <-ctx.DecryptFileAsync(asyncPath, asyncBack); err != nil {
		t.Fatal(err)
	}
	back, err = os.ReadFile(asyncBack)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, src) {
		t.Fatal("asynchronous file round-trip mismatch")
	}
}

func TestAsync(t *testing.T) {
	ctx, err := NewCipherContext(
		testKey(des.KeySize),
		des.New(),
		modes.CTR,
		padding.Zeros,
		make([]byte, des.BlockSize),
	)
	if err != nil {
		t.Fatal(err)
	}

	src := testData(1000)
	ch := ctx.EncryptAsync(src)
	res, ok := <-ch
	if !ok {
		t.Fatal("EncryptAsync closed without a result")
	}
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	if _, ok := <-ch; ok {
		t.Fatal("EncryptAsync sent more than one result")
	}

	ch = ctx.DecryptAsync(res.Data)
	res, ok = <-ch
	if !ok {
		t.Fatal("DecryptAsync closed without a result")
	}
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	if !bytes.Equal(res.Data, src) {
		t.Fatal("asynchronous round-trip mismatch")
	}
}

func TestAsyncParallel(t *testing.T) {
	ctx, err := NewCipherContext(
		testKey(des.KeySize),
		des.New(),
		modes.CTR,
		padding.Zeros,
		make([]byte, des.BlockSize),
	)
	if err != nil {
		t.Fatal(err)
	}

	src := testData(5000)
	ch := ctx.EncryptParallelAsync(src, 4)
	res, ok := <-ch
	if !ok {
		t.Fatal("EncryptParallelAsync closed without a result")
	}
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	if _, ok := <-ch; ok {
		t.Fatal("EncryptParallelAsync sent more than one result")
	}

	ch = ctx.DecryptParallelAsync(res.Data, 4)
	res, ok = <-ch
	if !ok {
		t.Fatal("DecryptParallelAsync closed without a result")
	}
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	if !bytes.Equal(res.Data, src) {
		t.Fatal("asynchronous parallel round-trip mismatch")
	}
}

func TestFileParallel(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "plain.bin")
	encPath := filepath.Join(dir, "cipher.bin")
	decPath := filepath.Join(dir, "plain.out")
	asyncEnc := filepath.Join(dir, "cipher.async")
	asyncDec := filepath.Join(dir, "plain.async")

	src := testData(8192)
	if err := os.WriteFile(srcPath, src, 0o640); err != nil {
		t.Fatal(err)
	}

	ctx, err := NewCipherContext(
		testKey(des.KeySize),
		des.New(),
		modes.CTR,
		padding.Zeros,
		make([]byte, des.BlockSize),
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := ctx.EncryptFileParallel(srcPath, encPath, 4); err != nil {
		t.Fatal(err)
	}
	if err := ctx.DecryptFileParallel(encPath, decPath, 4); err != nil {
		t.Fatal(err)
	}
	back, err := os.ReadFile(decPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, src) {
		t.Fatal("parallel file round-trip mismatch")
	}

	if err := <-ctx.EncryptFileParallelAsync(srcPath, asyncEnc, 4); err != nil {
		t.Fatal(err)
	}
	if err := <-ctx.DecryptFileParallelAsync(asyncEnc, asyncDec, 4); err != nil {
		t.Fatal(err)
	}
	back, err = os.ReadFile(asyncDec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, src) {
		t.Fatal("asynchronous parallel file round-trip mismatch")
	}
}

func TestParallelContext(t *testing.T) {
	cases := []struct {
		name string
		mode modes.ModeKind
		pad  padding.PaddingKind
		n    int
	}{
		{"ecb", modes.ECB, padding.PKCS7, 8*100 + 3},
		{"cbc", modes.CBC, padding.PKCS7, 8*100 + 3},
		{"cfb", modes.CFB, padding.Zeros, 8*100 + 3},
		{"ctr", modes.CTR, padding.Zeros, 8*100 + 3},
		{"rd", modes.RandomDelta, padding.Zeros, 8*100 + 3},
	}

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			ctx, err := NewCipherContext(
				testKey(des.KeySize),
				des.New(),
				tt.mode,
				tt.pad,
				modeIV(tt.mode, des.BlockSize),
				modeExtra(tt.mode, des.BlockSize)...,
			)
			if err != nil {
				t.Fatal(err)
			}

			src := testData(tt.n)
			seq, err := ctx.Encrypt(src)
			if err != nil {
				t.Fatal(err)
			}

			for _, workers := range []int{1, 2, 4} {
				got, err := ctx.EncryptParallel(src, workers)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, seq) {
					t.Fatalf("workers=%d: parallel ciphertext differs", workers)
				}

				back, err := ctx.DecryptParallel(got, workers)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(back, src) {
					t.Fatalf("workers=%d: parallel round-trip mismatch", workers)
				}
			}
		})
	}
}

func TestDecryptRejectsPartialCiphertext(t *testing.T) {
	ctx, err := NewCipherContext(
		testKey(des.KeySize),
		des.New(),
		modes.CBC,
		padding.PKCS7,
		make([]byte, des.BlockSize),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctx.Decrypt(make([]byte, 7)); err == nil {
		t.Fatal("expected an error for a partial ciphertext")
	}
}

func modeName(kind modes.ModeKind) string {
	switch kind {
	case modes.ECB:
		return "ecb"
	case modes.CBC:
		return "cbc"
	case modes.PCBC:
		return "pcbc"
	case modes.CFB:
		return "cfb"
	case modes.OFB:
		return "ofb"
	case modes.CTR:
		return "ctr"
	case modes.RandomDelta:
		return "rd"
	default:
		return "unknown"
	}
}

func padName(kind padding.PaddingKind) string {
	switch kind {
	case padding.Zeros:
		return "zeros"
	case padding.ANSIX923:
		return "ansi_x923"
	case padding.PKCS7:
		return "pkcs7"
	case padding.ISO10126:
		return "iso_10126"
	default:
		return "unknown"
	}
}
