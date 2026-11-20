package feistel

import (
	"crypto/internal/cipher"
	"fmt"
)

type Network struct {
	blockSize int
	keys      [][]byte
	exp       cipher.KeyExpander
	f         cipher.RoundTransformer
}

func NewNetwork(blockSize int, exp cipher.KeyExpander, f cipher.RoundTransformer) *Network {
	return &Network{blockSize: blockSize, exp: exp, f: f}
}

func (n *Network) SetKey(key []byte) error {
    keys, err := n.exp.ExpandKey(key)
    if err != nil {
        return err
    }
    if len(keys) == 0 {
        return fmt.Errorf("feistel: no round keys")
    }
    n.keys = keys
    return nil
}

func (net *Network) Process(block []byte, isDecrypt bool) ([]byte, error) {
	if len(block) != net.blockSize {
		return nil, fmt.Errorf("feistel: expected %d-byte block, got %d", net.blockSize, len(block))
	}
	if net.keys == nil {
		return nil, fmt.Errorf("feistel: key is not set")
	}

	half := net.blockSize / 2

	left := append([]byte(nil), block[:half]...)
	right := append([]byte(nil), block[half:]...)

	for i := range net.keys {
		keyIdx := i
		if isDecrypt {
			keyIdx = len(net.keys) - i - 1
		}
		fr, err := net.f.Apply(right, net.keys[keyIdx])
		if err != nil {
			return nil, err
		}

		if len(fr) != half {
			return nil, fmt.Errorf("feistel: round function returned %d bytes, want %d", len(fr), half)
		}

		for i := range fr {
			fr[i] ^= left[i]
		}

		left, right = right, fr
	}

	// Swap left and right for final output (for involution)
	out := make([]byte, 0, net.blockSize)
	out = append(out, right...)
	out = append(out, left...)

	return out, nil
}
