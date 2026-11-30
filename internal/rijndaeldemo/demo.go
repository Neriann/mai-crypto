// Package rijndaeldemo demonstrates the lab3 field and Rijndael APIs.
package rijndaeldemo

import (
	"bytes"
	"crypto/internal/cipherctx"
	"crypto/internal/gf256"
	"crypto/internal/modes"
	"crypto/internal/padding"
	"crypto/internal/rijndael"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

var sizes = []int{16, 24, 32}
var modeKinds = []modes.ModeKind{modes.ECB, modes.CBC, modes.PCBC, modes.CFB, modes.OFB, modes.CTR, modes.RandomDelta}
var paddingKinds = []padding.PaddingKind{padding.Zeros, padding.ANSIX923, padding.PKCS7, padding.ISO10126}
var fileNames = []string{"text.txt", "test.cpp", "empty.txt", "image.png", "voice.wav", "2526 МАИ ОК 1.pdf", "2627 МАИ Б3 ОК 3.pdf"}

// Run executes the demonstration. Run from the repository root so testdata is available.
func Run() error {
	w := os.Stdout
	fmt.Fprintln(w, "=== Rijndael demo ===")
	fmt.Fprintf(w, "Block/key sizes: 128, 192, 256 bits (all 9 combinations); CPU: %d (%s)\n", runtime.NumCPU(), runtime.GOARCH)
	fmt.Fprintln(w, "AES uses modulus 0x1B and a 128-bit block.")
	for _, step := range []func() error{
		func() error { return runGF(w) },
		func() error { return runMatrix(w, 4*1024) },
		func() error { return runModuli(w) },
		func() error { return runReuse(w) },
		func() error { return runFiles(w, "testdata", fileNames) },
	} {
		if err := step(); err != nil {
			return err
		}
	}
	fmt.Fprintln(w, "\nRijndael demo finished successfully.")
	return nil
}

func runGF(w io.Writer) error {
	fmt.Fprintln(w, "\n--- GF(2^8) service ---")
	s := gf256.Service{}
	mul, err := s.Mul(0x57, 0x83, 0x1B)
	if err != nil {
		return err
	}
	inv, err := s.Inverse(0x53, 0x1B)
	if err != nil {
		return err
	}
	if mul != 0xC1 || inv != 0xCA || s.Add(0x57, 0x83) != 0xD4 {
		return fmt.Errorf("GF arithmetic example mismatch")
	}
	fmt.Fprintf(w, "Add: 0x57 + 0x83 = 0x%02X; Mul: 0x57 * 0x83 = 0x%02X; Inverse(0x53) = 0x%02X (modulus 0x1B)\n", s.Add(0x57, 0x83), mul, inv)
	moduli := s.IrreduciblePolynomials()
	if len(moduli) != 30 {
		return fmt.Errorf("expected 30 irreducible moduli, got %d", len(moduli))
	}
	fmt.Fprint(w, "Irreducible modulus bytes (30):")
	for _, m := range moduli {
		fmt.Fprintf(w, " 0x%02X", m)
	}
	fmt.Fprintln(w)
	_, err = s.Mul(0x57, 0x83, 0x1A)
	var modulusErr *gf256.ModulusError
	if !errors.Is(err, gf256.ErrReducibleModulus) || !errors.As(err, &modulusErr) || modulusErr.Modulus != 0x1A {
		return fmt.Errorf("unexpected reducible-modulus error: %v", err)
	}
	fmt.Fprintf(w, "Caught: %v (errors.Is=true, errors.As=true, modulus=0x%02X)\n", err, modulusErr.Modulus)
	a, b := gf256.ModulusPolynomial(0x1B), gf256.ModulusPolynomial(0x1D)
	for _, p := range []gf256.Polynomial{multiply(a, b), multiply(multiply(a, a), b), {0x05}} {
		factors, err := s.Factor(p)
		if err != nil {
			return err
		}
		fmt.Fprintf(w, "Factor %s:\n", s.Format(p))
		product := gf256.Polynomial{1}
		for _, f := range factors {
			if f.Multiplicity < 1 || !s.IsIrreduciblePolynomial(f.Polynomial) {
				return fmt.Errorf("invalid factor")
			}
			fmt.Fprintf(w, "  (%s), multiplicity %d\n", s.Format(f.Polynomial), f.Multiplicity)
			for i := 0; i < f.Multiplicity; i++ {
				product = multiply(product, f.Polynomial)
			}
		}
		if !bytes.Equal(product, p) {
			return fmt.Errorf("factor reconstruction mismatch")
		}
	}
	return nil
}

// multiply forms the carry-less product of two little-endian bit streams.
func multiply(a, b gf256.Polynomial) gf256.Polynomial {
	out := make(gf256.Polynomial, len(a)+len(b))
	for i, av := range a {
		for j, bv := range b {
			for bit := 0; bit < 8; bit++ {
				if av&(1<<bit) != 0 {
					v := uint16(bv) << bit
					out[i+j] ^= byte(v)
					out[i+j+1] ^= byte(v >> 8)
				}
			}
		}
	}
	for len(out) > 0 && out[len(out)-1] == 0 {
		out = out[:len(out)-1]
	}
	return out
}

func safeRandom(n int) ([]byte, error) {
	data := make([]byte, n)
	if _, err := rand.Read(data); err != nil {
		return nil, err
	}
	if n > 0 && data[n-1] == 0 {
		data[n-1] = 1
	}
	return data, nil
}

func newContext(bs int, key []byte, modulus byte, mode modes.ModeKind, pad padding.PaddingKind) (*cipherctx.CipherContext, error) {
	c, err := rijndael.New(bs, len(key), modulus)
	if err != nil {
		return nil, err
	}
	var iv []byte
	if mode != modes.ECB && mode != modes.RandomDelta {
		iv = make([]byte, bs)
	}
	var extra []any
	if mode == modes.RandomDelta {
		d1, d2 := make([]byte, bs), make([]byte, bs)
		for i := range d1 {
			d1[i] = byte(0x10 + i)
		}
		d2[bs-1] = 3
		extra = []any{d1, d2}
	}
	return cipherctx.NewCipherContext(key, c, mode, pad, iv, extra...)
}

func runMatrix(w io.Writer, n int) error {
	fmt.Fprintln(w, "\n--- Block-cipher matrix ---")
	fmt.Fprintln(w, "Stream modes ignore padding. IVs and RandomDelta parameters are fixed for reproducibility.")
	data, err := safeRandom(n)
	if err != nil {
		return err
	}
	for _, bs := range sizes {
		for _, ks := range sizes {
			key, err := safeRandom(ks)
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "\nBlock=%d key=%d bits; plaintext=%d bytes\n", bs*8, ks*8, n)
			fmt.Fprintf(w, "  %-11s %-10s %8s %12s %12s\n", "mode", "padding", "ct", "encrypt", "decrypt")
			for _, mode := range modeKinds {
				for _, pad := range paddingKinds {
					ctx, err := newContext(bs, key, 0x1B, mode, pad)
					if err != nil {
						return err
					}
					start := time.Now()
					ct, err := ctx.Encrypt(data)
					enc := time.Since(start)
					if err != nil {
						return err
					}
					start = time.Now()
					pt, err := ctx.Decrypt(ct)
					dec := time.Since(start)
					if err != nil {
						return err
					}
					if !bytes.Equal(pt, data) {
						return fmt.Errorf("block=%d key=%d %s/%s: round-trip mismatch", bs, ks, modeName(mode), padName(pad))
					}
					fmt.Fprintf(w, "  %-11s %-10s %8d %12s %12s\n", modeName(mode), padName(pad), len(ct), enc.Round(time.Microsecond), dec.Round(time.Microsecond))
				}
			}
		}
	}
	return nil
}

func runModuli(w io.Writer) error {
	fmt.Fprintln(w, "\n--- Configurable modulus: block128/key128, CTR, 1024 bytes ---")
	key, err := safeRandom(16)
	if err != nil {
		return err
	}
	data, err := safeRandom(1024)
	if err != nil {
		return err
	}
	seen := make(map[string]byte)
	for _, m := range (gf256.Service{}).IrreduciblePolynomials() {
		ctx, err := newContext(16, key, m, modes.CTR, padding.PKCS7)
		if err != nil {
			return err
		}
		ct, err := ctx.Encrypt(data)
		if err != nil {
			return err
		}
		pt, err := ctx.Decrypt(ct)
		if err != nil {
			return err
		}
		if !bytes.Equal(data, pt) {
			return fmt.Errorf("modulus 0x%02X: round-trip mismatch", m)
		}
		if previous, ok := seen[string(ct)]; ok {
			return fmt.Errorf("moduli 0x%02X and 0x%02X produced identical ciphertext", previous, m)
		}
		seen[string(ct)] = m
		fmt.Fprintf(w, "  0x%02X  first ciphertext byte=0x%02X  OK\n", m, ct[0])
	}
	if len(seen) != 30 {
		return fmt.Errorf("expected 30 modulus results")
	}
	fmt.Fprintln(w, "Same key/plaintext/IV: all 30 full ciphertexts differ (first bytes may coincide).")
	return nil
}

func runReuse(w io.Writer) error {
	fmt.Fprintln(w, "\n--- Round-key reuse ---")
	for _, combo := range [][2]int{{16, 16}, {32, 24}} {
		bs, ks := combo[0], combo[1]
		key, err := safeRandom(ks)
		if err != nil {
			return err
		}
		reused, err := rijndael.New(bs, ks, 0x1B)
		if err != nil {
			return err
		}
		keys, err := reused.ExpandKey(key)
		if err != nil {
			return err
		}
		if len(keys) != max(bs/4, ks/4)+7 {
			return fmt.Errorf("unexpected round-key count")
		}
		if err := reused.SetRoundKeys(keys); err != nil {
			return err
		}
		fresh, err := rijndael.New(bs, ks, 0x1B)
		if err != nil {
			return err
		}
		if err := fresh.SetKey(key); err != nil {
			return err
		}
		for i := 0; i < 5; i++ {
			block, err := safeRandom(bs)
			if err != nil {
				return err
			}
			a, err := reused.Encrypt(block)
			if err != nil {
				return err
			}
			b, err := fresh.Encrypt(block)
			if err != nil {
				return err
			}
			if !bytes.Equal(a, b) {
				return fmt.Errorf("reused round keys mismatch")
			}
		}
		fmt.Fprintf(w, "  block=%d key=%d bits: Nr+1=%d, round key length=%d bytes; 5 blocks identical, reuse path expanded once: OK\n", bs*8, ks*8, len(keys), len(keys[0]))
	}
	return nil
}

type fileCase struct {
	mode   modes.ModeKind
	pad    padding.PaddingKind
	bs, ks int
}

func runFiles(w io.Writer, root string, names []string) error {
	fmt.Fprintln(w, "\n--- Real files: file API, 64 KiB chunks (block-aligned) ---")
	fmt.Fprintf(w, "  %-24s %8s %-11s %-10s %5s %5s %12s %12s %s\n", "file", "bytes", "mode", "padding", "block", "key", "encrypt", "decrypt", "status")
	dir, err := os.MkdirTemp("", "rijndael-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	for index, name := range names {
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			return err
		}
		src, enc, dec := filepath.Join(dir, "source"), filepath.Join(dir, "encrypted"), filepath.Join(dir, "decrypted")
		if err := os.WriteFile(src, data, 0o600); err != nil {
			return err
		}
		cases := []fileCase{{modes.CTR, padding.PKCS7, sizes[index%3], sizes[(index+1)%3]}}
		if name == "empty.txt" {
			cases = []fileCase{{modes.CBC, padding.PKCS7, 24, 32}}
		}
		if name == "text.txt" || name == "test.cpp" {
			cases = nil
			for i, m := range modeKinds {
				for j, p := range paddingKinds {
					cases = append(cases, fileCase{m, p, sizes[i%3], sizes[j%3]})
				}
			}
		}
		for _, c := range cases {
			key, err := safeRandom(c.ks)
			if err != nil {
				return err
			}
			ctx, err := newContext(c.bs, key, 0x1B, c.mode, c.pad)
			if err != nil {
				return err
			}
			start := time.Now()
			err = ctx.EncryptFile(src, enc)
			encTime := time.Since(start)
			if err != nil {
				return fmt.Errorf("%s encrypt: %w", name, err)
			}
			start = time.Now()
			err = ctx.DecryptFile(enc, dec)
			decTime := time.Since(start)
			if err != nil {
				return fmt.Errorf("%s decrypt: %w", name, err)
			}
			back, err := os.ReadFile(dec)
			if err != nil {
				return err
			}
			if !bytes.Equal(data, back) {
				return fmt.Errorf("%s %s/%s block=%d key=%d: file mismatch", name, modeName(c.mode), padName(c.pad), c.bs, c.ks)
			}
			fmt.Fprintf(w, "  %-24s %8d %-11s %-10s %5d %5d %12s %12s OK\n", name, len(data), modeName(c.mode), padName(c.pad), c.bs*8, c.ks*8, encTime.Round(time.Microsecond), decTime.Round(time.Microsecond))
		}
	}
	return nil
}

func modeName(m modes.ModeKind) string {
	switch m {
	case modes.ECB:
		return "ECB"
	case modes.CBC:
		return "CBC"
	case modes.PCBC:
		return "PCBC"
	case modes.CFB:
		return "CFB"
	case modes.OFB:
		return "OFB"
	case modes.CTR:
		return "CTR"
	case modes.RandomDelta:
		return "RandomDelta"
	}
	return "?"
}
func padName(p padding.PaddingKind) string {
	switch p {
	case padding.Zeros:
		return "Zeros"
	case padding.ANSIX923:
		return "ANSIX923"
	case padding.PKCS7:
		return "PKCS7"
	case padding.ISO10126:
		return "ISO10126"
	}
	return "?"
}
