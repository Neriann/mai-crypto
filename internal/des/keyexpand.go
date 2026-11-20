package des

import (
	"crypto/internal/bitperm"
	"crypto/internal/prerequisites"
	// "crypto/internal/cipher"
	"encoding/binary"
	"fmt"
)

type KeyExpander struct{}

// var _ cipher.KeyExpander = (*KeyExpander)(nil)

func (KeyExpander) ExpandKey(key []byte) ([][]byte, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("des: key input must be %d bytes, got %d", KeySize, len(key))
	}

	key56, err := bitperm.PermutePC1(binary.BigEndian.Uint64(key)) // erase the parity bits
	if err != nil {
		return nil, err
	}

	c, d := key56>>28, key56&0x0FFFFFFF

	keys := make([][]byte, RoundCount)

	for i := 0; i < RoundCount; i++ {
		c = bitperm.CycleLeft28(c, prerequisites.Shifts[i])
		d = bitperm.CycleLeft28(d, prerequisites.Shifts[i])

		merged := (c << 28) | d

		key48, err := bitperm.PermutePC2(merged)
		if err != nil {
			return nil, err
		}

		keys[i] = make([]byte, 6)

		for j := 0; j < 6; j++ {
			keys[i][j] = byte(key48 >> (8 * (5 - j)))
		}
	}
	return keys, nil
}
