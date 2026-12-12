package cipher

import "errors"

var (
	ErrKeySize   = errors.New("invalid key size")
	ErrBlockSize = errors.New("invalid block size")
	ErrNoKey     = errors.New("key is not set")
)

type BlockCipher interface {
	SetKey(key []byte) error
	Encrypt(block []byte) ([]byte, error)
	Decrypt(block []byte) ([]byte, error)
	BlockSize() int
}
