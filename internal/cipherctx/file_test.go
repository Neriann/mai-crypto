package cipherctx

import (
	"bytes"
	"crypto/internal/des"
	"crypto/internal/modes"
	"crypto/internal/padding"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestFileChunkCompatibility(t *testing.T) {
	for mode := modes.ECB; mode <= modes.RandomDelta; mode++ {
		t.Run(strconv.Itoa(int(mode)), func(t *testing.T) {
			ctx, err := NewCipherContext(testKey(des.KeySize), des.New(), mode, padding.PKCS7,
				modeIV(mode, des.BlockSize), modeExtra(mode, des.BlockSize)...)
			if err != nil {
				t.Fatal(err)
			}

			dir := t.TempDir()
			src := filepath.Join(dir, "source")
			dst := filepath.Join(dir, "encrypted")
			for _, size := range []int{fileChunkSize, fileChunkSize + 3} {
				plain := testData(size)
				want, err := ctx.Encrypt(plain)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(src, plain, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := <-ctx.EncryptFileParallelAsync(src, dst, 3); err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(dst)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, want) {
					t.Fatalf("size %d: file ciphertext differs from Encrypt", size)
				}
				if err := <-ctx.DecryptFileParallelAsync(dst, dst, 3); err != nil {
					t.Fatal(err)
				}
				got, err = os.ReadFile(dst)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, plain) {
					t.Fatalf("size %d: in-place decryption differs from original", size)
				}
			}
		})
	}
}

func TestFileZeroPaddingAcrossChunks(t *testing.T) {
	ctx, err := NewCipherContext(testKey(des.KeySize), des.New(), modes.CBC, padding.Zeros, make([]byte, des.BlockSize))
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	src := filepath.Join(dir, "source")
	dst := filepath.Join(dir, "result")
	plain := make([]byte, 2*fileChunkSize)
	plain[0] = 'x'
	ciphertext, err := ctx.Encrypt(plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, ciphertext, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ctx.DecryptFile(src, dst); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "x" {
		t.Fatalf("expected a single nonzero byte, got %d bytes", len(got))
	}

	if err := os.WriteFile(src, append(ciphertext, 0), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ctx.DecryptFile(src, dst); err == nil {
		t.Fatal("expected an error for a partial final block")
	}
	got, err = os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "x" {
		t.Fatal("invalid ciphertext changed the destination")
	}
}
