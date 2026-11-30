package rijndael

import (
	"encoding/binary"
	"fmt"
)

// ExpandKey expands key into Nr+1 round keys of BlockSize bytes each and
// returns them without installing them. The keys are laid out as consecutive
// four-byte words, so roundKey[4*col+row] belongs to state row row and column
// col.
//
// The schedule follows FIPS-197 generalized to the configured number of
// columns Nb and key words Nk: the extra SubWord step is used only when Nk > 6
// and i mod Nk == 4. The round constants are not a fixed AES table: rcon_1 is
// 1 and every following value is the previous one multiplied by x = 2 in the
// cipher's configured field.
func (c *Cipher) ExpandKey(key []byte) ([][]byte, error) {
	if len(key) != c.keySize {
		return nil, fmt.Errorf("rijndael: key must be %d bytes, got %d", c.keySize, len(key))
	}

	sbox := &tablesFor(c.field).sub
	total := c.nb * (c.nr + 1)
	words := make([]uint32, total)
	for i := 0; i < c.nk; i++ {
		words[i] = binary.BigEndian.Uint32(key[4*i:])
	}

	rcon := byte(1)
	for i := c.nk; i < total; i++ {
		temp := words[i-1]
		switch {
		case i%c.nk == 0:
			temp = subWord(rotWord(temp), sbox) ^ uint32(rcon)<<24
			rcon = c.field.Mul(rcon, 2)
		case c.nk > 6 && i%c.nk == 4:
			temp = subWord(temp, sbox)
		}
		words[i] = words[i-c.nk] ^ temp
	}

	roundKeys := make([][]byte, c.nr+1)
	for round := 0; round <= c.nr; round++ {
		roundKey := make([]byte, c.blockSize)
		for w := 0; w < c.nb; w++ {
			binary.BigEndian.PutUint32(roundKey[4*w:], words[round*c.nb+w])
		}
		roundKeys[round] = roundKey
	}
	return roundKeys, nil
}

// rotWord rotates a key-schedule word left by one byte: the most significant
// byte becomes the least significant one.
func rotWord(w uint32) uint32 {
	return w<<8 | w>>24
}

// subWord replaces every byte of a key-schedule word with its S-box entry.
func subWord(w uint32, sbox *[256]byte) uint32 {
	return uint32(sbox[byte(w>>24)])<<24 |
		uint32(sbox[byte(w>>16)])<<16 |
		uint32(sbox[byte(w>>8)])<<8 |
		uint32(sbox[byte(w)])
}
