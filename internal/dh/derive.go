package dh

import (
	"fmt"
	"math/big"

	"coursework/internal/kdf"
)

// Key sizes in bytes of the symmetric algorithms of the lab.
const (
	// DESKeySize is the DES key size in bytes.
	DESKeySize = 8
	// RijndaelKeySize128 is the Rijndael/AES key size of 128 bits in bytes.
	RijndaelKeySize128 = 16
	// RijndaelKeySize192 is the Rijndael/AES key size of 192 bits in bytes.
	RijndaelKeySize192 = 24
	// RijndaelKeySize256 is the Rijndael/AES key size of 256 bits in bytes.
	RijndaelKeySize256 = 32
)

// HKDF context strings. They separate the DES and Rijndael keys derived from
// one shared secret, as recommended for a multi-key derivation.
const (
	contextDES         = "des"
	contextRijndael128 = "rijndael-128"
	contextRijndael192 = "rijndael-192"
	contextRijndael256 = "rijndael-256"
)

// DeriveKey derives a key of size bytes from a Diffie-Hellman shared secret
// with HKDF-SHA256 (RFC 5869): the big-endian octets of the secret are the
// input keying material, the salt is empty and the context string is the HKDF
// info parameter.
func DeriveKey(secret *big.Int, context string, size int) ([]byte, error) {
	if secret == nil || secret.Sign() <= 0 {
		return nil, fmt.Errorf("dh: shared secret must be a positive integer")
	}
	if context == "" {
		return nil, fmt.Errorf("dh: key derivation context must not be empty")
	}

	key, err := kdf.HKDF(secret.Bytes(), nil, []byte(context), size)
	if err != nil {
		return nil, fmt.Errorf("dh: key derivation: %w", err)
	}
	return key, nil
}

// DeriveDESKey derives an 8-byte DES key from the shared secret.
func DeriveDESKey(secret *big.Int) ([]byte, error) {
	return DeriveKey(secret, contextDES, DESKeySize)
}

// DeriveRijndaelKey derives a Rijndael key from the shared secret. The key
// size must be 16, 24 or 32 bytes.
func DeriveRijndaelKey(secret *big.Int, size int) ([]byte, error) {
	var context string
	switch size {
	case RijndaelKeySize128:
		context = contextRijndael128
	case RijndaelKeySize192:
		context = contextRijndael192
	case RijndaelKeySize256:
		context = contextRijndael256
	default:
		return nil, fmt.Errorf("dh: Rijndael key size %d must be 16, 24 or 32 bytes", size)
	}
	return DeriveKey(secret, context, size)
}
