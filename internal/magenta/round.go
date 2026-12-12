package magenta

var substitution = makeSubstitution()

func makeSubstitution() (table [256]byte) {
	value := byte(1)
	for i := 0; i < 255; i++ {
		table[i] = value
		high := value & 0x80
		value <<= 1
		if high != 0 {
			value ^= 0x65 // x^8 + x^6 + x^5 + x^2 + 1
		}
	}
	return table
}

// The butterfly transform T is four applications of Pi.
func butterfly(block [16]byte) [16]byte {
	for range 4 {
		var next [16]byte
		for i := range 8 {
			left, right := block[i], block[i+8]
			next[2*i] = substitution[left^substitution[right]]
			next[2*i+1] = substitution[right^substitution[left]]
		}
		block = next
	}
	return block
}

func transform(right, key [8]byte) (output [8]byte) {
	var input [16]byte
	copy(input[:8], right[:])
	copy(input[8:], key[:])
	state := butterfly(input)
	for range 2 {
		var next [16]byte
		for i := range 8 {
			next[i] = input[i] ^ state[2*i]
			next[i+8] = input[i+8] ^ state[2*i+1]
		}
		state = butterfly(next)
	}
	for i := range output {
		output[i] = state[2*i]
	}
	return output
}
