package bitperm

import (
	"crypto/internal/prerequisites"
	"fmt"
)

type BitOrder int

const (
	MSBFirst BitOrder = iota // Most Significant Bit
	LSBFirst                 // Least Significant Bit
)

type IndexBase int

const (
	ZeroBased IndexBase = iota
	OneBased
)

func Permute(data []byte, table []int, order BitOrder, base IndexBase) ([]byte, error) {
	totalBits := 8 * len(data)

	resultLen := (len(table) + 7) / 8
	result := make([]byte, resultLen)

	for i, tableVal := range table {
		bitIdx := tableVal
		if base == OneBased {
			bitIdx--
		}
		if bitIdx < 0 || bitIdx >= totalBits {
			return nil, fmt.Errorf("invalid bit index %d in permutation table", tableVal)
		}

		srcByteIdx := bitIdx / 8
		srcBitOffset := bitIdx % 8

		if order == MSBFirst {
			srcBitOffset = 7 - srcBitOffset
		}

		bit := (data[srcByteIdx] >> srcBitOffset) & 1

		destByteIdx := i / 8
		destBitOffset := i % 8

		if order == MSBFirst {
			destBitOffset = 7 - destBitOffset
		}

		if bit == 1 {
			result[destByteIdx] |= (1 << destBitOffset)
		}
	}
	return result, nil
}

func CycleLeft28(val uint64, k int) uint64 {
	return ((val << k) | (val >> (28 - k))) & 0x0FFFFFFF
}

func PermuteUInt64(data uint64, srcWidth int, table []int) (uint64, error) {
	dstWidth := len(table)

	if srcWidth < 1 || srcWidth > 64 {
		return 0, fmt.Errorf("invalid source width %d", srcWidth)
	}

	var result uint64
	for i, tableVal := range table {
		if tableVal < 1 || tableVal > srcWidth {
			return 0, fmt.Errorf("invalid bit index %d in permutation table", tableVal)
		}
		bit := (data >> (srcWidth - tableVal)) & 1
		result |= bit << (dstWidth - 1 - i)
	}
	return result, nil
}

func PermutePC1(key uint64) (uint64, error) {
	return PermuteUInt64(key, 64, prerequisites.PC1[:])
}

func PermutePC2(key56 uint64) (uint64, error) {
	return PermuteUInt64(key56, 56, prerequisites.PC2[:])
}

func ExpandPermute(right_block_half uint32) (uint64, error) {
	return PermuteUInt64(uint64(right_block_half), 32, prerequisites.E[:])
}
