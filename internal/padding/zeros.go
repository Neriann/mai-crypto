package padding

import "fmt"

// zeros implements zero padding: the source is extended with zero bytes up to
// the next block boundary. If the source is already aligned, it is returned
// unchanged. Because trailing zero bytes are ambiguous, Unpad removes all of
// them; this scheme is not suitable for arbitrary binary data.
type zeros struct{}

var _ Padding = zeros{}

func (zeros) Pad(src []byte, blockSize int) ([]byte, error) {
	if err := checkBlockSize(blockSize); err != nil {
		return nil, err
	}

	pad := (blockSize - len(src)%blockSize) % blockSize
	out := make([]byte, len(src)+pad)
	copy(out, src)
	return out, nil
}

func (zeros) Unpad(src []byte, blockSize int) ([]byte, error) {
	if err := checkBlockSize(blockSize); err != nil {
		return nil, err
	}
	if len(src)%blockSize != 0 {
		return nil, fmt.Errorf("padding/zeros: source length %d is not a multiple of block size %d", len(src), blockSize)
	}

	end := len(src)
	for end > 0 && src[end-1] == 0 {
		end--
	}
	return src[:end], nil
}
