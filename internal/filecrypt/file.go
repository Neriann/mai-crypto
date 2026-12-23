package filecrypt

import (
	"errors"
	"fmt"
	"strings"

	"coursework/internal/cipher"
	"coursework/internal/macguffin"
	"coursework/internal/magenta"
)

const accountMagic = "MAI1"

var ErrEnvelope = errors.New("invalid encrypted file or wrong key/algorithm")

func algorithm(name string, key []byte) (cipher.BlockCipher, byte, error) {
	var block cipher.BlockCipher
	var id byte
	switch strings.ToLower(name) {
	case "macguffin":
		block, id = &macguffin.Cipher{}, 1
	case "magenta":
		block, id = &magenta.Cipher{}, 2
	default:
		return nil, 0, fmt.Errorf("unknown algorithm %q", name)
	}
	return block, id, block.SetKey(key)
}
