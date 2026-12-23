package filecrypt

import (
	"errors"
	"strings"

	"coursework/internal/fileapi"
	"coursework/internal/kdf"
)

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
