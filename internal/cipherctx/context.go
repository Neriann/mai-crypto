package cipherctx

import (
	"crypto/internal/cipher"
	"crypto/internal/modes"
	"crypto/internal/padding"
	"fmt"
)

type CipherContext struct {
	cipher  cipher.BlockCipher
	mode    modes.Mode
	padding padding.Padding
	iv      []byte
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
		return nil, fmt.Errorf("iv: got %d bytes, want %d", got, want)
	}

	return &CipherContext{cipher: c, mode: m, padding: p, iv: append([]byte(nil), iv...)}, nil
}

func (c *CipherContext) Encrypt(data []byte) ([]byte, error) {
	if c.mode.NeedsPadding() {
		
	}
}
