package padding

import (
	"crypto/rand"
	"fmt"
)

// iso10126 implements ISO 10126 padding: random bytes are appended, and the
// last byte contains the total number of padding bytes. The random filler makes
// the padding non-deterministic; only the last byte is used by Unpad.
type iso10126 struct{}

var _ Padding = iso10126{}

func (iso10126) Pad(src []byte, blockSize int) ([]byte, error) {
	if err := checkByteBlockSize(blockSize); err != nil {
		return nil, err
	}

	n := padCount(len(src), blockSize)
	out := make([]byte, len(src)+n)
	copy(out, src)
	if n > 1 {
		if _, err := rand.Read(out[len(src) : len(out)-1]); err != nil {
			return nil, fmt.Errorf("padding/iso_10126: random filler: %w", err)
		}
	}
	out[len(out)-1] = byte(n)
	return out, nil
}

func (iso10126) Unpad(src []byte, blockSize int) ([]byte, error) {
	if err := checkByteBlockSize(blockSize); err != nil {
		return nil, err
	}
	if len(src) == 0 || len(src)%blockSize != 0 {
		return nil, fmt.Errorf("padding/iso_10126: invalid source length %d", len(src))
	}

	n := int(src[len(src)-1])
	if n == 0 || n > blockSize || n > len(src) {
		return nil, fmt.Errorf("padding/iso_10126: invalid padding length %d", n)
	}
	return src[:len(src)-n], nil
}
