package filecrypt

import (
	"errors"
	"io"
	"strings"

	"coursework/internal/fileapi"
	"coursework/internal/kdf"
)

var ErrManualKey = errors.New("файл MAI1 зашифрован ручным ключом. Для него нужен прежний клиент и исходный ключ")

func accountFileKey(name string, key []byte) ([]byte, error) {
	if len(key) != fileapi.AccountKeySize {
		return nil, errors.New("invalid account key length")
	}
	switch strings.ToLower(name) {
	case "macguffin":
		return kdf.HKDF(key, nil, []byte("mai-storage/macguffin/v1"), 16)
	case "magenta":
		return kdf.HKDF(key, nil, []byte("mai-storage/magenta/v1"), 32)
	default:
		return nil, errors.New("unknown account file algorithm")
	}
}

func SealAccountStream(name string, accountKey []byte, src io.Reader, dst io.Writer) error {
	key, err := accountFileKey(name, accountKey)
	if err != nil {
		return err
	}
	defer clear(key)
	return sealStream(accountMagic, name, key, src, dst)
}

func ReceiveAccount(accountKey []byte, src io.Reader, dst io.Writer) error {
	return receive(accountMagic, "", accountKey, src, dst)
}
