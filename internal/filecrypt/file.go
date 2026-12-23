package filecrypt

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"

	"coursework/internal/cipher"
	"coursework/internal/macguffin"
	"coursework/internal/magenta"
)

const (
	MaxPlaintext = 8 << 20
	MaxEnvelope  = MaxPlaintext + 4 + 1 + 2*magenta.BlockSize + sha256.Size
	magic        = "MAI1"
	accountMagic = "MAI2"
)

var (
	ErrTooLarge = errors.New("file exceeds size limit")
	ErrEnvelope = errors.New("invalid encrypted file or wrong key/algorithm")
)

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

func Seal(name string, key, plaintext []byte) ([]byte, error) {
	if len(plaintext) > MaxPlaintext {
		return nil, ErrTooLarge
	}
	block, id, err := algorithm(name, key)
	if err != nil {
		return nil, err
	}
	size := block.BlockSize()
	padding := size - len(plaintext)%size
	header := len(magic) + 1
	payload := make([]byte, header+size+len(plaintext)+padding, header+size+len(plaintext)+padding+sha256.Size)
	copy(payload, magic)
	payload[len(magic)] = id
	previous := payload[header : header+size]
	rand.Read(previous)
	body := payload[header+size:]
	copy(body, plaintext)
	for i := len(plaintext); i < len(body); i++ {
		body[i] = byte(padding)
	}
	for offset := 0; offset < len(body); offset += size {
		current := body[offset : offset+size]
		for i := range current {
			current[i] ^= previous[i]
		}
		encrypted, err := block.Encrypt(current)
		if err != nil {
			return nil, err
		}
		copy(current, encrypted)
		previous = current
	}
	return append(payload, tag(id, key, payload)...), nil
}

func Open(name string, key, envelope []byte) ([]byte, error) {
	if len(envelope) > MaxEnvelope {
		return nil, ErrTooLarge
	}
	block, id, err := algorithm(name, key)
	if err != nil {
		return nil, err
	}
	size := block.BlockSize()
	header := len(magic) + 1
	if len(envelope) < header+2*size+sha256.Size || string(envelope[:len(magic)]) != magic || envelope[len(magic)] != id {
		return nil, ErrEnvelope
	}
	payload := envelope[:len(envelope)-sha256.Size]
	body := payload[header+size:]
	if len(body)%size != 0 || !hmac.Equal(envelope[len(payload):], tag(id, key, payload)) {
		return nil, ErrEnvelope
	}
	result := make([]byte, len(body))
	previous := payload[header : header+size]
	for offset := 0; offset < len(body); offset += size {
		current := body[offset : offset+size]
		plain, err := block.Decrypt(current)
		if err != nil {
			return nil, err
		}
		for i := range plain {
			result[offset+i] = plain[i] ^ previous[i]
		}
		previous = current
	}
	padding := int(result[len(result)-1])
	if padding == 0 || padding > size {
		return nil, ErrEnvelope
	}
	for _, value := range result[len(result)-padding:] {
		if value != byte(padding) {
			return nil, ErrEnvelope
		}
	}
	result = result[:len(result)-padding]
	if len(result) > MaxPlaintext {
		return nil, ErrTooLarge
	}
	return result, nil
}

func tag(id byte, key, payload []byte) []byte {
	derive := hmac.New(sha256.New, key)
	derive.Write([]byte("MAI1 file authentication"))
	derive.Write([]byte{id})
	mac := hmac.New(sha256.New, derive.Sum(nil))
	mac.Write(payload)
	return mac.Sum(nil)
}
