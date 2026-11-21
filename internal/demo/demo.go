// Package demo contains the shared driver used by cmd/demo-des and
// cmd/demo-deal. It exercises every mode and padding on random data, runs the
// file API on real text, image, audio, video and source files in several
// modes, and demonstrates asynchronous and parallel processing.
package demo

import (
	"bytes"
	"crypto/internal/cipher"
	"crypto/internal/cipherctx"
	"crypto/internal/modes"
	"crypto/internal/padding"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

// Factory creates a fresh cipher with an unset key.
type Factory func() cipher.BlockCipher

var modeKinds = []modes.ModeKind{
	modes.ECB,
	modes.CBC,
	modes.PCBC,
	modes.CFB,
	modes.OFB,
	modes.CTR,
	modes.RandomDelta,
}

var paddingKinds = []padding.PaddingKind{
	padding.Zeros,
	padding.ANSIX923,
	padding.PKCS7,
	padding.ISO10126,
}

// safeRandom returns n random bytes with a non-zero last byte. Zero padding
// strips trailing zeros, so a random zero at the end would make the Zeros
// round-trip fail intermittently.
func safeRandom(n int) ([]byte, error) {
	data := make([]byte, n)
	if _, err := rand.Read(data); err != nil {
		return nil, err
	}
	if len(data) > 0 && data[len(data)-1] == 0 {
		data[len(data)-1] = 1
	}
	return data, nil
}

// Run executes the full demonstration. keySizes contains the key lengths in
// bytes, blockSize is the cipher block size and fileSize is the target size of
// each synthetic file.
func Run(name string, newCipher Factory, keySizes []int, blockSize, fileSize int) error {
	fmt.Printf("=== %s demo ===\n", name)
	fmt.Printf("block size: %d bytes, CPU: %d\n", blockSize, runtime.NumCPU())

	data, err := safeRandom(4 * 1024)
	if err != nil {
		return err
	}

	for i, keySize := range keySizes {
		key := make([]byte, keySize)
		if _, err := rand.Read(key); err != nil {
			return err
		}

		fmt.Printf("\n--- %s-%d ---\n", name, keySize*8)
		if err := runMatrix(name, newCipher, key, blockSize, data); err != nil {
			return err
		}

		if i == 0 {
			if err := runFiles(name, newCipher, key, blockSize, fileSize); err != nil {
				return err
			}
			if err := runAsyncParallel(name, newCipher, key, blockSize, data); err != nil {
				return err
			}
		}
	}

	fmt.Printf("\n%s demo finished successfully.\n", name)
	return nil
}

func runMatrix(name string, newCipher Factory, key []byte, blockSize int, data []byte) error {
	fmt.Printf("\n  %s: modes x paddings (%d bytes)\n", name, len(data))
	fmt.Printf("  %-4s %-10s %8s %10s %10s\n", "mode", "padding", "ct", "encrypt", "decrypt")

	for _, modeKind := range modeKinds {
		for _, padKind := range paddingKinds {
			ctx, err := cipherctx.NewCipherContext(
				key,
				newCipher(),
				modeKind,
				padKind,
				modeIV(modeKind, blockSize),
				modeExtra(modeKind, blockSize)...,
			)
			if err != nil {
				return fmt.Errorf("%s/%s: %w", modeName(modeKind), padName(padKind), err)
			}

			start := time.Now()
			ct, err := ctx.Encrypt(data)
			encDur := time.Since(start)
			if err != nil {
				return fmt.Errorf("%s/%s encrypt: %w", modeName(modeKind), padName(padKind), err)
			}

			start = time.Now()
			pt, err := ctx.Decrypt(ct)
			decDur := time.Since(start)
			if err != nil {
				return fmt.Errorf("%s/%s decrypt: %w", modeName(modeKind), padName(padKind), err)
			}
			if !bytes.Equal(pt, data) {
				return fmt.Errorf("%s/%s: round-trip mismatch", modeName(modeKind), padName(padKind))
			}

			fmt.Printf("  %-4s %-10s %8d %10s %10s\n",
				modeName(modeKind), padName(padKind), len(ct),
				encDur.Round(time.Microsecond), decDur.Round(time.Microsecond))
		}
	}
	return nil
}

type sample struct {
	name string
	data []byte
}

func runFiles(name string, newCipher Factory, key []byte, blockSize, fileSize int) error {
	samples, err := makeSamples(fileSize)
	if err != nil {
		return err
	}

	dir, err := os.MkdirTemp("", "crypto-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	fileModes := []modes.ModeKind{
		modes.ECB, modes.CBC, modes.PCBC, modes.CFB,
		modes.OFB, modes.CTR, modes.RandomDelta,
	}

	fmt.Printf("\n  %s: real files in several modes (file API)\n", name)
	fmt.Printf("  %-11s %-5s %8s %8s %10s %10s %s\n",
		"file", "mode", "plain", "cipher", "encrypt", "decrypt", "status")

	for _, s := range samples {
		srcPath := filepath.Join(dir, s.name)
		if err := os.WriteFile(srcPath, s.data, 0o600); err != nil {
			return err
		}

		for _, modeKind := range fileModes {
			ctx, err := cipherctx.NewCipherContext(
				key,
				newCipher(),
				modeKind,
				padding.PKCS7,
				modeIV(modeKind, blockSize),
				modeExtra(modeKind, blockSize)...,
			)
			if err != nil {
				return fmt.Errorf("%s/%s: %w", s.name, modeName(modeKind), err)
			}

			encPath := filepath.Join(dir, s.name+"."+modeName(modeKind)+".enc")
			decPath := filepath.Join(dir, s.name+"."+modeName(modeKind)+".dec")

			start := time.Now()
			if err := ctx.EncryptFile(srcPath, encPath); err != nil {
				return fmt.Errorf("%s/%s encrypt: %w", s.name, modeName(modeKind), err)
			}
			encDur := time.Since(start)

			start = time.Now()
			if err := ctx.DecryptFile(encPath, decPath); err != nil {
				return fmt.Errorf("%s/%s decrypt: %w", s.name, modeName(modeKind), err)
			}
			decDur := time.Since(start)

			back, err := os.ReadFile(decPath)
			if err != nil {
				return err
			}
			if !bytes.Equal(back, s.data) {
				return fmt.Errorf("%s/%s: file round-trip mismatch", s.name, modeName(modeKind))
			}

			info, err := os.Stat(encPath)
			if err != nil {
				return err
			}

			fmt.Printf("  %-11s %-5s %8d %8d %10s %10s %s\n",
				s.name, modeName(modeKind), len(s.data), info.Size(),
				encDur.Round(time.Microsecond), decDur.Round(time.Microsecond), "OK")
		}
	}
	return nil
}

func runAsyncParallel(name string, newCipher Factory, key []byte, blockSize int, data []byte) error {
	fmt.Printf("\n  %s: async / parallel\n", name)
	workers := runtime.NumCPU()

	// Async on CTR.
	ctx, err := cipherctx.NewCipherContext(
		key, newCipher(), modes.CTR, padding.Zeros, make([]byte, blockSize),
	)
	if err != nil {
		return err
	}
	res := <-ctx.EncryptAsync(data)
	if res.Err != nil {
		return res.Err
	}
	back := <-ctx.DecryptAsync(res.Data)
	if back.Err != nil {
		return back.Err
	}
	if !bytes.Equal(back.Data, data) {
		return fmt.Errorf("async CTR round-trip mismatch")
	}
	fmt.Printf("  async CTR: %d bytes OK\n", len(data))

	// Combined asynchronous + parallel CTR.
	res = <-ctx.EncryptParallelAsync(data, workers)
	if res.Err != nil {
		return res.Err
	}
	back = <-ctx.DecryptParallelAsync(res.Data, workers)
	if back.Err != nil {
		return back.Err
	}
	if !bytes.Equal(back.Data, data) {
		return fmt.Errorf("async parallel CTR round-trip mismatch")
	}
	fmt.Printf("  async parallel CTR: workers=%d, %d bytes OK\n", workers, len(data))

	// Parallel ECB.
	ctx, err = cipherctx.NewCipherContext(
		key, newCipher(), modes.ECB, padding.PKCS7, nil,
	)
	if err != nil {
		return err
	}
	seq, err := ctx.Encrypt(data)
	if err != nil {
		return err
	}
	par, err := ctx.EncryptParallel(data, workers)
	if err != nil {
		return err
	}
	if !bytes.Equal(par, seq) {
		return fmt.Errorf("parallel ECB ciphertext differs from the sequential one")
	}
	out, err := ctx.DecryptParallel(par, workers)
	if err != nil {
		return err
	}
	if !bytes.Equal(out, data) {
		return fmt.Errorf("parallel ECB round-trip mismatch")
	}
	fmt.Printf("  parallel ECB: workers=%d, %d bytes OK\n", workers, len(data))

	// Parallel decryption of CBC and CFB.
	for _, kind := range []modes.ModeKind{modes.CBC, modes.CFB} {
		ctx, err := cipherctx.NewCipherContext(
			key, newCipher(), kind, padding.PKCS7, modeIV(kind, blockSize),
		)
		if err != nil {
			return err
		}
		ct, err := ctx.Encrypt(data)
		if err != nil {
			return err
		}
		pt, err := ctx.DecryptParallel(ct, workers)
		if err != nil {
			return err
		}
		if !bytes.Equal(pt, data) {
			return fmt.Errorf("parallel %s decryption mismatch", modeName(kind))
		}
		fmt.Printf("  parallel %s decryption: workers=%d, %d bytes OK\n",
			modeName(kind), workers, len(data))
	}

	// Parallel Random Delta.
	ctx, err = cipherctx.NewCipherContext(
		key, newCipher(), modes.RandomDelta, padding.Zeros, nil,
		modeExtra(modes.RandomDelta, blockSize)...,
	)
	if err != nil {
		return err
	}
	seq, err = ctx.Encrypt(data)
	if err != nil {
		return err
	}
	par, err = ctx.EncryptParallel(data, workers)
	if err != nil {
		return err
	}
	if !bytes.Equal(par, seq) {
		return fmt.Errorf("parallel RD ciphertext differs from the sequential one")
	}
	out, err = ctx.DecryptParallel(par, workers)
	if err != nil {
		return err
	}
	if !bytes.Equal(out, data) {
		return fmt.Errorf("parallel RD round-trip mismatch")
	}
	fmt.Printf("  parallel RD: workers=%d, %d bytes OK\n", workers, len(data))

	// Combined asynchronous + parallel file API on Random Delta.
	dir, err := os.MkdirTemp("", "crypto-demo-file-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	srcPath := filepath.Join(dir, "source.bin")
	encPath := filepath.Join(dir, "encrypted.bin")
	decPath := filepath.Join(dir, "decrypted.bin")
	if err := os.WriteFile(srcPath, data, 0o600); err != nil {
		return err
	}
	if err := <-ctx.EncryptFileParallelAsync(srcPath, encPath, workers); err != nil {
		return err
	}
	if err := <-ctx.DecryptFileParallelAsync(encPath, decPath, workers); err != nil {
		return err
	}
	fileBack, err := os.ReadFile(decPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(fileBack, data) {
		return fmt.Errorf("async parallel file API round-trip mismatch")
	}
	fmt.Printf("  async parallel file API: workers=%d, %d bytes OK\n", workers, len(data))
	return nil
}

func makeSamples(fileSize int) ([]sample, error) {
	text := bytes.Repeat([]byte("The quick brown fox jumps over the lazy dog. "), fileSize/45+1)
	text = text[:fileSize]

	img, err := makePNG()
	if err != nil {
		return nil, err
	}

	audio := makeWAV(fileSize / 2)
	video := makeVideo(fileSize)
	source, err := makeSource()
	if err != nil {
		return nil, err
	}

	samples := []sample{
		{"text.txt", text},
		{"image.png", img},
		{"audio.wav", audio},
		{"video.mp4", video},
		{"source.go", source},
	}

	// Add the project README as an additional real text file when available.
	if readme, err := makeReadme(); err == nil && len(readme) > 0 {
		samples = append(samples, sample{"README.md", readme})
	}

	return samples, nil
}

func makePNG() ([]byte, error) {
	const size = 64
	img := image.NewRGBA(image.Rect(0, 0, size, size))
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			img.Set(x, y, color.RGBA{
				R: uint8(x * 4),
				G: uint8(y * 4),
				B: uint8((x + y) * 2),
				A: 0xFF,
			})
		}
	}

	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func makeWAV(samples int) []byte {
	const sampleRate = 8000
	if samples < 1 {
		samples = 1
	}
	dataLen := samples * 2
	buf := make([]byte, 44+dataLen)

	copy(buf[0:4], "RIFF")
	binary.LittleEndian.PutUint32(buf[4:8], uint32(36+dataLen))
	copy(buf[8:12], "WAVE")
	copy(buf[12:16], "fmt ")
	binary.LittleEndian.PutUint32(buf[16:20], 16)
	binary.LittleEndian.PutUint16(buf[20:22], 1) // PCM
	binary.LittleEndian.PutUint16(buf[22:24], 1) // mono
	binary.LittleEndian.PutUint32(buf[24:28], sampleRate)
	binary.LittleEndian.PutUint32(buf[28:32], sampleRate*2)
	binary.LittleEndian.PutUint16(buf[32:34], 2)
	binary.LittleEndian.PutUint16(buf[34:36], 16)
	copy(buf[36:40], "data")
	binary.LittleEndian.PutUint32(buf[40:44], uint32(dataLen))

	for i := 0; i < samples; i++ {
		v := int16(12000 * math.Sin(2*math.Pi*440*float64(i)/sampleRate))
		binary.LittleEndian.PutUint16(buf[44+i*2:], uint16(v))
	}
	return buf
}

func makeVideo(size int) []byte {
	if size < 32 {
		size = 32
	}
	buf := make([]byte, size)
	// A minimal ISO base media file header followed by random payload.
	copy(buf, []byte{
		0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p',
		'i', 's', 'o', 'm', 0x00, 0x00, 0x02, 0x00,
		'i', 's', 'o', 'm', 'i', 's', 'o', '2',
	})
	if _, err := rand.Read(buf[24:]); err != nil {
		return make([]byte, size)
	}
	return buf
}

func makeSource() ([]byte, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return []byte("package main\n"), nil
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return data, nil
}

func makeReadme() ([]byte, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return nil, fmt.Errorf("cannot locate demo source")
	}
	return os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "README.md"))
}

func modeIV(kind modes.ModeKind, blockSize int) []byte {
	if kind == modes.ECB || kind == modes.RandomDelta {
		return nil
	}
	return make([]byte, blockSize)
}

func modeExtra(kind modes.ModeKind, blockSize int) []any {
	if kind != modes.RandomDelta {
		return nil
	}
	delta1 := make([]byte, blockSize)
	for i := range delta1 {
		delta1[i] = byte(0x10 + i)
	}
	delta2 := make([]byte, blockSize)
	delta2[blockSize-1] = 3
	return []any{delta1, delta2}
}

func modeName(kind modes.ModeKind) string {
	switch kind {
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
		return "RD"
	default:
		return "?"
	}
}

func padName(kind padding.PaddingKind) string {
	switch kind {
	case padding.Zeros:
		return "Zeros"
	case padding.ANSIX923:
		return "X9.23"
	case padding.PKCS7:
		return "PKCS#7"
	case padding.ISO10126:
		return "ISO10126"
	default:
		return "?"
	}
}
