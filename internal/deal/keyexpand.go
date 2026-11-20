package deal

import (
	"crypto/internal/cipher"
	"crypto/internal/des"
	"encoding/binary"
	"fmt"
)

const (
	BlockSize  = 16 // 128 bit
	KeySize128 = 16 // 128 bit
	KeySize192 = 24 // 192 bit
	KeySize256 = 32 // 256 bit

	Rounds128 = 6
	Rounds192 = 6
	Rounds256 = 8
)

// fixedKey is the fixed DES key K used by the DEAL key schedule.
var fixedKey = []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}

// KeyExpander implements the DEAL key schedule from Knudsen's report.
type KeyExpander struct{}

var _ cipher.KeyExpander = KeyExpander{}

func (KeyExpander) ExpandKey(key []byte) ([][]byte, error) {
	var rounds int
	switch len(key) {
	case KeySize128:
		rounds = Rounds128
	case KeySize192:
		rounds = Rounds192
	case KeySize256:
		rounds = Rounds256
	default:
		return nil, fmt.Errorf("deal: key must be %d, %d or %d bytes, got %d",
			KeySize128, KeySize192, KeySize256, len(key))
	}

	s := len(key) / 8
	master := make([][]byte, s)
	for i := 0; i < s; i++ {
		master[i] = append([]byte(nil), key[i*8:(i+1)*8]...)
	}

	fixed := des.New()
	if err := fixed.SetKey(fixedKey); err != nil {
		return nil, fmt.Errorf("deal: fixed DES key: %w", err)
	}

	keys := make([][]byte, rounds)
	for i := 0; i < rounds; i++ {
		var in [8]byte
		copy(in[:], master[i%s])

		if i > 0 {
			for j := 0; j < 8; j++ {
				in[j] ^= keys[i-1][j]
			}
		}

		// The first s subkeys use only the master keys and the previous
		// subkey. Later subkeys are additionally XORed with <1>, <2>, <4>,
		// <8>, where <n> has bit (n-1) set in big-endian notation.
		if i >= s {
			constant := uint64(1) << (63 - (i - s))
			var off [8]byte
			binary.BigEndian.PutUint64(off[:], constant)
			for j := 0; j < 8; j++ {
				in[j] ^= off[j]
			}
		}

		rk, err := fixed.Encrypt(in[:])
		if err != nil {
			return nil, fmt.Errorf("deal: key schedule round %d: %w", i+1, err)
		}
		if len(rk) != 8 {
			return nil, fmt.Errorf("deal: DES returned %d bytes, want 8", len(rk))
		}
		keys[i] = rk
	}
	return keys, nil
}
