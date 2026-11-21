package cipherctx

import (
	"crypto/internal/cipher"
	"crypto/internal/modes"
	"crypto/internal/padding"
	"fmt"
	"os"
)

type CipherContext struct {
	cipher  cipher.BlockCipher
	mode    modes.Mode
	padding padding.Padding
	iv      []byte
}

// Result is returned by the asynchronous encryption and decryption methods.
type Result struct {
	Data []byte
	Err  error
}

func NewCipherContext(
	key []byte,
	c cipher.BlockCipher,
	mode modes.ModeKind,
	pad padding.PaddingKind,
	iv []byte,
	extra ...any,
) (*CipherContext, error) {
	m, err := modes.NewMode(mode, extra...)
	if err != nil {
		return nil, err
	}

	p, err := padding.NewPadding(pad, extra...)
	if err != nil {
		return nil, err
	}

	if err := c.SetKey(key); err != nil {
		return nil, err
	}

	if got, want := len(iv), m.IVSize(c.BlockSize()); got != want {
		return nil, fmt.Errorf("cipherctx: iv length %d, want %d", got, want)
	}

	return &CipherContext{cipher: c, mode: m, padding: p, iv: append([]byte(nil), iv...)}, nil
}

func (c *CipherContext) prepareEncrypt(data []byte) ([]byte, error) {
	if c.mode.NeedsPadding() {
		return c.padding.Pad(data, c.cipher.BlockSize())
	}
	return append([]byte(nil), data...), nil
}

// Encrypt encrypts an arbitrary byte slice. For modes that need padding, the
// source is padded to the cipher block size first. For stream-like modes the
// length is preserved.
func (c *CipherContext) Encrypt(data []byte) ([]byte, error) {
	src, err := c.prepareEncrypt(data)
	if err != nil {
		return nil, err
	}

	dst := make([]byte, len(src))
	if err := c.mode.Encrypt(c.cipher, c.iv, dst, src); err != nil {
		return nil, err
	}
	return dst, nil
}

// Decrypt decrypts an arbitrary byte slice and removes padding when the mode
// requires it.
func (c *CipherContext) Decrypt(data []byte) ([]byte, error) {
	bs := c.cipher.BlockSize()
	if c.mode.NeedsPadding() && len(data)%bs != 0 {
		return nil, fmt.Errorf("cipherctx: ciphertext length %d is not a multiple of block size %d", len(data), bs)
	}

	dst := make([]byte, len(data))
	if err := c.mode.Decrypt(c.cipher, c.iv, dst, data); err != nil {
		return nil, err
	}

	if c.mode.NeedsPadding() {
		return c.padding.Unpad(dst, bs)
	}
	return dst, nil
}

// EncryptParallel is Encrypt with explicit parallelism. ECB, CTR and Random
// Delta split independent blocks between workers; CBC and CFB encryption is
// inherently serial and falls back to the sequential implementation.
func (c *CipherContext) EncryptParallel(data []byte, workers int) ([]byte, error) {
	src, err := c.prepareEncrypt(data)
	if err != nil {
		return nil, err
	}

	dst := make([]byte, len(src))
	if pm, ok := c.mode.(modes.ParallelMode); ok {
		if err := pm.EncryptParallel(c.cipher, c.iv, dst, src, workers); err != nil {
			return nil, err
		}
	} else if err := c.mode.Encrypt(c.cipher, c.iv, dst, src); err != nil {
		return nil, err
	}
	return dst, nil
}

// DecryptParallel is Decrypt with explicit parallelism. ECB, CBC, CFB, CTR and
// Random Delta split independent blocks between workers; other modes fall back
// to the sequential implementation.
func (c *CipherContext) DecryptParallel(data []byte, workers int) ([]byte, error) {
	bs := c.cipher.BlockSize()
	if c.mode.NeedsPadding() && len(data)%bs != 0 {
		return nil, fmt.Errorf("cipherctx: ciphertext length %d is not a multiple of block size %d", len(data), bs)
	}

	dst := make([]byte, len(data))
	if pm, ok := c.mode.(modes.ParallelMode); ok {
		if err := pm.DecryptParallel(c.cipher, c.iv, dst, data, workers); err != nil {
			return nil, err
		}
	} else if err := c.mode.Decrypt(c.cipher, c.iv, dst, data); err != nil {
		return nil, err
	}

	if c.mode.NeedsPadding() {
		return c.padding.Unpad(dst, bs)
	}
	return dst, nil
}

// EncryptParallelAsync runs EncryptParallel in a separate goroutine. It
// combines asynchronous execution with parallel block processing.
func (c *CipherContext) EncryptParallelAsync(data []byte, workers int) <-chan Result {
	ch := make(chan Result, 1)
	go func() {
		out, err := c.EncryptParallel(data, workers)
		ch <- Result{Data: out, Err: err}
		close(ch)
	}()
	return ch
}

// DecryptParallelAsync runs DecryptParallel in a separate goroutine.
func (c *CipherContext) DecryptParallelAsync(data []byte, workers int) <-chan Result {
	ch := make(chan Result, 1)
	go func() {
		out, err := c.DecryptParallel(data, workers)
		ch <- Result{Data: out, Err: err}
		close(ch)
	}()
	return ch
}

// EncryptAsync runs Encrypt in a separate goroutine. The returned channel is
// buffered and closed after exactly one Result.
func (c *CipherContext) EncryptAsync(data []byte) <-chan Result {
	ch := make(chan Result, 1)
	go func() {
		out, err := c.Encrypt(data)
		ch <- Result{Data: out, Err: err}
		close(ch)
	}()
	return ch
}

// DecryptAsync runs Decrypt in a separate goroutine.
func (c *CipherContext) DecryptAsync(data []byte) <-chan Result {
	ch := make(chan Result, 1)
	go func() {
		out, err := c.Decrypt(data)
		ch <- Result{Data: out, Err: err}
		close(ch)
	}()
	return ch
}

// EncryptFile reads srcPath, encrypts its contents and writes the result to
// dstPath. The permissions of the source file are reused when possible.
func (c *CipherContext) EncryptFile(srcPath, dstPath string) error {
	data, perm, err := readFile(srcPath)
	if err != nil {
		return err
	}
	out, err := c.Encrypt(data)
	if err != nil {
		return err
	}
	return os.WriteFile(dstPath, out, perm)
}

// DecryptFile reads srcPath, decrypts its contents and writes the result to
// dstPath.
func (c *CipherContext) DecryptFile(srcPath, dstPath string) error {
	data, perm, err := readFile(srcPath)
	if err != nil {
		return err
	}
	out, err := c.Decrypt(data)
	if err != nil {
		return err
	}
	return os.WriteFile(dstPath, out, perm)
}

// EncryptFileAsync runs EncryptFile in a separate goroutine.
func (c *CipherContext) EncryptFileAsync(srcPath, dstPath string) <-chan error {
	ch := make(chan error, 1)
	go func() {
		ch <- c.EncryptFile(srcPath, dstPath)
		close(ch)
	}()
	return ch
}

// DecryptFileAsync runs DecryptFile in a separate goroutine.
func (c *CipherContext) DecryptFileAsync(srcPath, dstPath string) <-chan error {
	ch := make(chan error, 1)
	go func() {
		ch <- c.DecryptFile(srcPath, dstPath)
		close(ch)
	}()
	return ch
}

// EncryptFileParallel reads srcPath, encrypts it using parallel block
// processing and writes the result to dstPath.
func (c *CipherContext) EncryptFileParallel(srcPath, dstPath string, workers int) error {
	data, perm, err := readFile(srcPath)
	if err != nil {
		return err
	}
	out, err := c.EncryptParallel(data, workers)
	if err != nil {
		return err
	}
	return os.WriteFile(dstPath, out, perm)
}

// DecryptFileParallel reads srcPath, decrypts it using parallel block
// processing and writes the result to dstPath.
func (c *CipherContext) DecryptFileParallel(srcPath, dstPath string, workers int) error {
	data, perm, err := readFile(srcPath)
	if err != nil {
		return err
	}
	out, err := c.DecryptParallel(data, workers)
	if err != nil {
		return err
	}
	return os.WriteFile(dstPath, out, perm)
}

// EncryptFileParallelAsync runs EncryptFileParallel in a separate goroutine.
func (c *CipherContext) EncryptFileParallelAsync(srcPath, dstPath string, workers int) <-chan error {
	ch := make(chan error, 1)
	go func() {
		ch <- c.EncryptFileParallel(srcPath, dstPath, workers)
		close(ch)
	}()
	return ch
}

// DecryptFileParallelAsync runs DecryptFileParallel in a separate goroutine.
func (c *CipherContext) DecryptFileParallelAsync(srcPath, dstPath string, workers int) <-chan error {
	ch := make(chan error, 1)
	go func() {
		ch <- c.DecryptFileParallel(srcPath, dstPath, workers)
		close(ch)
	}()
	return ch
}

func readFile(path string) ([]byte, os.FileMode, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, 0, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	return data, info.Mode().Perm(), nil
}
