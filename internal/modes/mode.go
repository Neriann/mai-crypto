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

// ParallelMode is implemented by modes that can process data in independent
// chunks. The context uses it when the caller explicitly asks for parallelism.
type ParallelMode interface {
	EncryptParallel(bc cipher.BlockCipher, iv, dst, src []byte, workers int) error
	DecryptParallel(bc cipher.BlockCipher, iv, dst, src []byte, workers int) error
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

// check validates the arguments shared by the stream-like modes (CFB, OFB,
// CTR and Random Delta). These modes do not require the source length to be a
// multiple of the block size: the last block may be truncated.
func check(bc cipher.BlockCipher, iv, dst, src []byte) (int, error) {
	bs := bc.BlockSize()
	if len(iv) != bs {
		return 0, fmt.Errorf("modes: iv length %d, want %d", len(iv), bs)
	}
	if len(dst) != len(src) {
		return 0, fmt.Errorf("modes: destination length %d, want %d", len(dst), len(src))
	}
	return bs, nil
}
