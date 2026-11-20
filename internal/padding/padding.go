package padding

import "fmt"

type PaddingKind int

const (
	Zeros PaddingKind = iota
	ANSIX923
	PKCS7
	ISO10126
)

type Padding interface {
	Pad(src []byte, blockSize int) ([]byte, error)
	Unpad(src []byte, blockSize int) ([]byte, error)
}

func NewPadding(kind PaddingKind, extra ...any) (Padding, error) {
	switch kind {
	case Zeros:
		return zeros{}, nil
	case ANSIX923:
		return ansiX923{}, nil
	case PKCS7:
		return pkcs7{}, nil
	case ISO10126:
		return iso10126{}, nil
	default:
		return nil, fmt.Errorf("padding: unknown kind %d", kind)
	}
}

func checkBlockSize(blockSize int) error {
	if blockSize <= 0 {
		return fmt.Errorf("padding: block size %d must be positive", blockSize)
	}
	return nil
}

func checkByteBlockSize(blockSize int) error {
	if err := checkBlockSize(blockSize); err != nil {
		return err
	}
	if blockSize > 255 {
		return fmt.Errorf("padding: block size %d exceeds 255", blockSize)
	}
	return nil
}

// padCount returns the number of padding bytes for the schemes that always
// add between 1 and blockSize bytes (PKCS7, ANSI X.923, ISO 10126).
func padCount(srcLen, blockSize int) int {
	n := blockSize - srcLen%blockSize
	if n == 0 {
		n = blockSize
	}
	return n
}
