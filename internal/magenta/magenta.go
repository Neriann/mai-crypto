package magenta

import "coursework/internal/cipher"

const BlockSize = 16

type Cipher struct {
	keys   [8][8]byte
	rounds int
}

var _ cipher.BlockCipher = (*Cipher)(nil)

func (c *Cipher) SetKey(key []byte) error {
	var order []int
	switch len(key) {
	case 16:
		order = []int{0, 0, 1, 1, 0, 0}
	case 24:
		order = []int{0, 1, 2, 2, 1, 0}
	case 32:
		order = []int{0, 1, 2, 3, 3, 2, 1, 0}
	default:
		return cipher.ErrKeySize
	}
	c.rounds = len(order)
	for i, part := range order {
		c.keys[i] = [8]byte(key[8*part : 8*(part+1)])
	}
	return nil
}

func (*Cipher) BlockSize() int { return BlockSize }

func (c *Cipher) Encrypt(block []byte) ([]byte, error) {
	if err := c.checkBlock(block); err != nil {
		return nil, err
	}
	left, right := c.encrypt([8]byte(block[:8]), [8]byte(block[8:]))
	return join(left, right), nil
}

func (c *Cipher) Decrypt(block []byte) ([]byte, error) {
	if err := c.checkBlock(block); err != nil {
		return nil, err
	}
	// The subkey sequence is palindromic, so inversion swaps the halves twice.
	right, left := c.encrypt([8]byte(block[8:]), [8]byte(block[:8]))
	return join(left, right), nil
}

func (c *Cipher) encrypt(left, right [8]byte) ([8]byte, [8]byte) {
	for _, key := range c.keys[:c.rounds] {
		mixed := transform(right, key)
		for i := range left {
			left[i] ^= mixed[i]
		}
		left, right = right, left
	}
	return left, right
}

func (c *Cipher) checkBlock(block []byte) error {
	if len(block) != BlockSize {
		return cipher.ErrBlockSize
	}
	if c.rounds == 0 {
		return cipher.ErrNoKey
	}
	return nil
}

func join(left, right [8]byte) []byte {
	block := make([]byte, BlockSize)
	copy(block, left[:])
	copy(block[8:], right[:])
	return block
}
