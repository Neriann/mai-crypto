package modes

import (
	"crypto/internal/cipher"
	"fmt"
)

type ModeKind int

const (
	ECB ModeKind = iota
	CBC
	PCBC
	CFB
	OFB
	CTR
	RandomDelta
)

type Mode interface {
	Encrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error
	Decrypt(bc cipher.BlockCipher, iv []byte, dst, src []byte) error
	IVSize(blockSize int) int
	NeedsPadding() bool
}

func NewMode(kind ModeKind, extra ...any) (Mode, error) {
	switch kind {
	case ECB:
		return ecb{}, nil
	case CBC:
		return cbc{}, nil
	case PCBC:
		return pcbc{}, nil
	case CFB:
		return cfb{}, nil
	case OFB:
		return ofb{}, nil
	case CTR:
		return ctr{}, nil
	case RandomDelta:
		return newRandomDelta(extra...)
	default:
		return nil, fmt.Errorf("unknown mode %d", kind)
	}
}

func check(bc cipher.BlockCipher, iv, dst, src []byte) (int, error) {
	bs := bc.BlockSize()
	if len(iv) != bs {
		return 0, fmt.Errorf("modes/cfb: iv length %d, want %d", len(iv), bs)
	}
	if len(src)%bs != 0 {
		return 0, fmt.Errorf("modes/cfb: source length %d is not a multiple of block size %d", len(src), bs)
	}
	if len(dst) != len(src) {
		return 0, fmt.Errorf("modes/cfb: destination length %d, want %d", len(dst), len(src))
	}
	return bs, nil
}
