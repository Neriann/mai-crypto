package macguffin

import (
	"encoding/binary"

	"coursework/internal/cipher"
)

const (
	BlockSize = 8
	KeySize   = 16
	rounds    = 32
)

type Cipher struct {
	keys  [rounds][3]uint16
	ready bool
}

var _ cipher.BlockCipher = (*Cipher)(nil)

func (c *Cipher) SetKey(key []byte) error {
	if len(key) != KeySize {
		return cipher.ErrKeySize
	}
	c.keys = [rounds][3]uint16{}
	for offset := 0; offset < KeySize; offset += BlockSize {
		state := decode(key[offset : offset+BlockSize])
		for round := range c.keys {
			state = c.encrypt(state)
			for word := range c.keys[round] {
				c.keys[round][word] ^= state[word]
			}
		}
	}
	c.ready = true
	return nil
}

func (*Cipher) BlockSize() int { return BlockSize }

func (c *Cipher) Encrypt(block []byte) ([]byte, error) {
	if err := c.checkBlock(block); err != nil {
		return nil, err
	}
	return encode(c.encrypt(decode(block))), nil
}

func (c *Cipher) Decrypt(block []byte) ([]byte, error) {
	if err := c.checkBlock(block); err != nil {
		return nil, err
	}
	state := decode(block)
	for round := rounds - 1; round >= 0; round-- {
		a, b, d, left := state[0], state[1], state[2], state[3]
		state = [4]uint16{left ^ transform(a, b, d, c.keys[round]), a, b, d}
	}
	return encode(state), nil
}

func (c *Cipher) checkBlock(block []byte) error {
	if len(block) != BlockSize {
		return cipher.ErrBlockSize
	}
	if !c.ready {
		return cipher.ErrNoKey
	}
	return nil
}

func (c *Cipher) encrypt(state [4]uint16) [4]uint16 {
	for _, key := range &c.keys {
		left, a, b, d := state[0], state[1], state[2], state[3]
		state = [4]uint16{a, b, d, left ^ transform(a, b, d, key)}
	}
	return state
}

func decode(block []byte) (state [4]uint16) {
	for i := range state {
		state[i] = binary.LittleEndian.Uint16(block[2*i:])
	}
	return state
}

func encode(state [4]uint16) []byte {
	block := make([]byte, BlockSize)
	for i, word := range state {
		binary.LittleEndian.PutUint16(block[2*i:], word)
	}
	return block
}
