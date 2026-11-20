package padding

import "fmt"

// pkcs7 implements PKCS#7 padding: every padding byte equals the number of
// padding bytes, which is always in [1, blockSize].
type pkcs7 struct{}

var _ Padding = pkcs7{}

func (pkcs7) Pad(src []byte, blockSize int) ([]byte, error) {
	if err := checkByteBlockSize(blockSize); err != nil {
		return nil, err
	}

	n := padCount(len(src), blockSize)
	out := make([]byte, len(src)+n)
	copy(out, src)
	for i := len(src); i < len(out); i++ {
		out[i] = byte(n)
	}
	return out, nil
}

func (pkcs7) Unpad(src []byte, blockSize int) ([]byte, error) {
	if err := checkByteBlockSize(blockSize); err != nil {
		return nil, err
	}
	if len(src) == 0 || len(src)%blockSize != 0 {
		return nil, fmt.Errorf("padding/pkcs7: invalid source length %d", len(src))
	}

	n := int(src[len(src)-1])
	if n == 0 || n > blockSize || n > len(src) {
		return nil, fmt.Errorf("padding/pkcs7: invalid padding length %d", n)
	}
	for _, b := range src[len(src)-n:] {
		if int(b) != n {
			return nil, fmt.Errorf("padding/pkcs7: inconsistent padding byte %d", b)
		}
	}
	return src[:len(src)-n], nil
}
