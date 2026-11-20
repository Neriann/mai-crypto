package des

import (
	"crypto/internal/bitperm"
	"crypto/internal/prerequisites"
	"encoding/binary"
	"fmt"
)

type desRoundTransformer struct{}

func (desRoundTransformer) Apply(half, roundKey []byte) ([]byte, error) {
	if len(half) != 4 {
		return nil, fmt.Errorf("des: round input must be 4 bytes, got %d", len(half))
	}
	if len(roundKey) != 6 {
		return nil, fmt.Errorf("des: round key must be 6 bytes, got %d", len(roundKey))
	}

	// TODO: may be writing universal func
	var key48 uint64
	for _, b := range roundKey {
		key48 = key48<<8 | uint64(b)
	}

	expanded, err := bitperm.ExpandPermute(binary.BigEndian.Uint32(half))

	if err != nil {
		return nil, err
	}

	state := expanded ^ key48

	var out uint32
	for i, sbox := range prerequisites.SBoxes {
		six := (state >> (42 - 6*i)) & 0x3F
		row := ((six & 0x20) >> 4) | (six & 0x01)
		col := (six >> 1) & 0x0F

		out |= uint32(sbox[row][col]) << (28 - 4*i)
	}

	permuted, err := bitperm.PermuteUInt64(uint64(out), 32, prerequisites.P[:])

	if err != nil {
		return nil, err
	}

	ans := make([]byte, 4)
	binary.BigEndian.PutUint32(ans, uint32(permuted))

	return ans, nil
}
