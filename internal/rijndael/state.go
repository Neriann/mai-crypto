package rijndael

import "coursework/internal/gf256"

// The state is stored column by column: the byte at row r and column c lives
// at index r+4*c. The helpers below transform such a byte slice in place.

// shiftOffsets returns the left rotation applied to each row by ShiftRows for
// a state with nb columns. The Rijndael specification uses 0,1,2,3 for 4- and
// 6-column states and 0,1,3,4 for the 8-column (256-bit block) state.
func shiftOffsets(nb int) [4]int {
	if nb == 8 {
		return [4]int{0, 1, 3, 4}
	}
	return [4]int{0, 1, 2, 3}
}

// subBytes replaces each state byte by its S-box entry.
func subBytes(state []byte, sbox *[256]byte) {
	for i, b := range state {
		state[i] = sbox[b]
	}
}

// invSubBytes replaces each state byte by its inverse S-box entry.
func invSubBytes(state []byte, invSBox *[256]byte) {
	for i, b := range state {
		state[i] = invSBox[b]
	}
}

// shiftRows rotates row r left by shiftOffsets(nb)[r] columns.
func shiftRows(state []byte, nb int) {
	shifts := shiftOffsets(nb)
	var tmp [8]byte
	for r := 1; r < 4; r++ {
		for col := 0; col < nb; col++ {
			tmp[col] = state[r+4*((col+shifts[r])%nb)]
		}
		for col := 0; col < nb; col++ {
			state[r+4*col] = tmp[col]
		}
	}
}

// invShiftRows rotates row r right by shiftOffsets(nb)[r] columns, undoing
// shiftRows.
func invShiftRows(state []byte, nb int) {
	shifts := shiftOffsets(nb)
	var tmp [8]byte
	for r := 1; r < 4; r++ {
		for col := 0; col < nb; col++ {
			tmp[(col+shifts[r])%nb] = state[r+4*col]
		}
		for col := 0; col < nb; col++ {
			state[r+4*col] = tmp[col]
		}
	}
}

// addRoundKey XORs the round key into the state. Addition in GF(2^8) is XOR.
func addRoundKey(state, roundKey []byte) {
	for i := range state {
		state[i] ^= roundKey[i]
	}
}

// mixColumns multiplies every state column by the Rijndael MixColumns matrix
// using the configured field.
func mixColumns(f *gf256.Field, nb int, state []byte) {
	for col := 0; col < nb; col++ {
		i := 4 * col
		a0, a1, a2, a3 := state[i], state[i+1], state[i+2], state[i+3]
		state[i] = f.Add(f.Add(f.Mul(a0, 2), f.Mul(a1, 3)), f.Add(a2, a3))
		state[i+1] = f.Add(f.Add(a0, f.Mul(a1, 2)), f.Add(f.Mul(a2, 3), a3))
		state[i+2] = f.Add(f.Add(a0, a1), f.Add(f.Mul(a2, 2), f.Mul(a3, 3)))
		state[i+3] = f.Add(f.Add(f.Mul(a0, 3), a1), f.Add(a2, f.Mul(a3, 2)))
	}
}

// invMixColumns multiplies every state column by the inverse MixColumns
// matrix using the configured field.
func invMixColumns(f *gf256.Field, nb int, state []byte) {
	for col := 0; col < nb; col++ {
		i := 4 * col
		a0, a1, a2, a3 := state[i], state[i+1], state[i+2], state[i+3]
		state[i] = f.Add(f.Add(f.Mul(a0, 14), f.Mul(a1, 11)), f.Add(f.Mul(a2, 13), f.Mul(a3, 9)))
		state[i+1] = f.Add(f.Add(f.Mul(a0, 9), f.Mul(a1, 14)), f.Add(f.Mul(a2, 11), f.Mul(a3, 13)))
		state[i+2] = f.Add(f.Add(f.Mul(a0, 13), f.Mul(a1, 9)), f.Add(f.Mul(a2, 14), f.Mul(a3, 11)))
		state[i+3] = f.Add(f.Add(f.Mul(a0, 11), f.Mul(a1, 13)), f.Add(f.Mul(a2, 9), f.Mul(a3, 14)))
	}
}
