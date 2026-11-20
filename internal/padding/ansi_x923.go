package padding

import "fmt"

// ansiX923 implements ANSI X.923 padding: zero bytes are appended, and the
// last byte contains the total number of padding bytes.
type ansiX923 struct{}

var _ Padding = ansiX923{}

func (ansiX923) Pad(src []byte, blockSize int) ([]byte, error) {
	if err := checkByteBlockSize(blockSize); err != nil {
		return nil, err
	}

	n := padCount(len(src), blockSize)
	out := make([]byte, len(src)+n)
	copy(out, src)
	out[len(out)-1] = byte(n)
	return out, nil
}

func (ansiX923) Unpad(src []byte, blockSize int) ([]byte, error) {
	if err := checkByteBlockSize(blockSize); err != nil {
		return nil, err
	}
	if len(src) == 0 || len(src)%blockSize != 0 {
		return nil, fmt.Errorf("padding/ansi_x923: invalid source length %d", len(src))
	}

	n := int(src[len(src)-1])
	if n == 0 || n > blockSize || n > len(src) {
		return nil, fmt.Errorf("padding/ansi_x923: invalid padding length %d", n)
	}
	for _, b := range src[len(src)-n : len(src)-1] {
		if b != 0 {
			return nil, fmt.Errorf("padding/ansi_x923: non-zero padding byte %d", b)
		}
	}
	return src[:len(src)-n], nil
}
