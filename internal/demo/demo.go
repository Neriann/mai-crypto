// Package demo contains the shared driver used by cmd/demo-des and
// cmd/demo-deal. It exercises every mode and padding on random data and on
// synthetic text, image, audio, video and source files.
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

// Run executes the full demonstration. keySizes contains the key lengths in
// bytes, blockSize is the cipher block size and fileSize is the target size of
// each synthetic file.
func Run(name string, newCipher Factory, keySizes []int, blockSize, fileSize int) error {
	fmt.Printf("=== %s demo ===\n", name)
	fmt.Printf("block size: %d bytes, CPU: %d\n", blockSize, runtime.NumCPU())

	data := make([]byte, 4*1024)
	if _, err := rand.Read(data); err != nil {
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
	fmt.Printf("\n  modes x paddings (%d bytes)\n", len(data))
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

	ctx, err := cipherctx.NewCipherContext(
		key, newCipher(), modes.CBC, padding.PKCS7, make([]byte, blockSize),
	)
	if err != nil {
		return err
	}

	fmt.Printf("\n  files (CBC + PKCS#7)\n")
	fmt.Printf("  %-12s %8s %8s %10s %10s\n", "file", "plain", "cipher", "encrypt", "decrypt")

	for _, s := range samples {
		start := time.Now()
		ct, err := ctx.Encrypt(s.data)
		encDur := time.Since(start)
		if err != nil {
			return fmt.Errorf("%s encrypt: %w", s.name, err)
		}

		start = time.Now()
		pt, err := ctx.Decrypt(ct)
		decDur := time.Since(start)
		if err != nil {
			return fmt.Errorf("%s decrypt: %w", s.name, err)
		}
		if !bytes.Equal(pt, s.data) {
			return fmt.Errorf("%s: round-trip mismatch", s.name)
		}

		fmt.Printf("  %-12s %8d %8d %10s %10s\n",
			s.name, len(s.data), len(ct),
			encDur.Round(time.Microsecond), decDur.Round(time.Microsecond))
	}

	// Exercise the file API on the text sample.
	dir, err := os.MkdirTemp("", "crypto-demo-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	srcPath := filepath.Join(dir, "source.bin")
	encPath := filepath.Join(dir, "encrypted.bin")
	decPath := filepath.Join(dir, "decrypted.bin")
	if err := os.WriteFile(srcPath, samples[0].data, 0o600); err != nil {
		return err
	}
	if err := ctx.EncryptFile(srcPath, encPath); err != nil {
		return err
	}
	if err := ctx.DecryptFile(encPath, decPath); err != nil {
		return err
	}
	back, err := os.ReadFile(decPath)
	if err != nil {
		return err
	}
	if !bytes.Equal(back, samples[0].data) {
		return fmt.Errorf("file API: round-trip mismatch")
	}
	fmt.Printf("  file API: %s -> %s -> %s OK\n", srcPath, encPath, decPath)
	return nil
}

func runAsyncParallel(name string, newCipher Factory, key []byte, blockSize int, data []byte) error {
	fmt.Printf("\n  async / parallel\n")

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
	par, err := ctx.EncryptParallel(data, runtime.NumCPU())
	if err != nil {
		return err
	}
	if !bytes.Equal(par, seq) {
		return fmt.Errorf("parallel ECB ciphertext differs from the sequential one")
	}
	out, err := ctx.DecryptParallel(par, runtime.NumCPU())
	if err != nil {
		return err
	}
	if !bytes.Equal(out, data) {
		return fmt.Errorf("parallel ECB round-trip mismatch")
	}
	fmt.Printf("  parallel ECB: workers=%d, %d bytes OK\n", runtime.NumCPU(), len(data))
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

	return []sample{
		{"text.txt", text},
		{"image.png", img},
		{"audio.wav", audio},
		{"video.mp4", video},
		{"source.go", source},
	}, nil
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
	delta2 := make([]byte, blockSize)
	delta2[blockSize-1] = 1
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
