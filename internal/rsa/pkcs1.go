package rsa

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

// encryptBlock implements RSAEP with the EME-PKCS1-v1_5 encoding from
// RFC 8017 (PKCS#1 v1.5):
//
//	EM = 0x00 || 0x02 || PS || 0x00 || M
//
// PS consists of at least eight non-zero random bytes.
func (s *Service) encryptBlock(key *PublicKey, message []byte) ([]byte, error) {
	k := key.Size()
	if len(message) > k-11 {
		return nil, fmt.Errorf("rsa: message of %d bytes exceeds the %d-byte PKCS#1 limit", len(message), k-11)
	}

	paddingLength := k - len(message) - 3
	encoded := make([]byte, k)
	encoded[1] = 2

	if err := fillNonZero(encoded[2 : 2+paddingLength]); err != nil {
		return nil, err
	}
	encoded[2+paddingLength] = 0
	copy(encoded[3+paddingLength:], message)

	m := new(big.Int).SetBytes(encoded)
	c, err := s.numbers.ModPow(m, key.E, key.N)
	if err != nil {
		return nil, fmt.Errorf("rsa: encrypt block: %w", err)
	}
	return encodeFixed(c, k)
}

// decryptBlock implements RSADP followed by EME-PKCS1-v1_5 decoding.
func (s *Service) decryptBlock(key *PrivateKey, ciphertext []byte) ([]byte, error) {
	k := key.Size()
	if len(ciphertext) != k {
		return nil, fmt.Errorf("rsa: ciphertext block has %d bytes, want %d", len(ciphertext), k)
	}

	c := new(big.Int).SetBytes(ciphertext)
	if c.Cmp(key.N) >= 0 {
		return nil, fmt.Errorf("rsa: ciphertext representative is not less than the modulus")
	}

	m, err := s.numbers.ModPow(c, key.D, key.N)
	if err != nil {
		return nil, fmt.Errorf("rsa: decrypt block: %w", err)
	}
	encoded, err := encodeFixed(m, k)
	if err != nil {
		return nil, fmt.Errorf("rsa: decrypt block: %w", err)
	}

	if encoded[0] != 0 || encoded[1] != 2 {
		return nil, fmt.Errorf("rsa: invalid PKCS#1 v1.5 block header")
	}

	separator := -1
	for i := 2; i < len(encoded); i++ {
		if encoded[i] == 0 {
			separator = i
			break
		}
	}
	if separator < 0 {
		return nil, fmt.Errorf("rsa: PKCS#1 v1.5 separator not found")
	}
	if separator < 10 {
		return nil, fmt.Errorf("rsa: PKCS#1 v1.5 padding is shorter than eight bytes")
	}

	message := make([]byte, len(encoded)-separator-1)
	copy(message, encoded[separator+1:])
	return message, nil
}

func fillNonZero(dst []byte) error {
	if len(dst) == 0 {
		return nil
	}
	if _, err := rand.Read(dst); err != nil {
		return fmt.Errorf("rsa: random padding: %w", err)
	}
	for i := range dst {
		for dst[i] == 0 {
			if _, err := rand.Read(dst[i : i+1]); err != nil {
				return fmt.Errorf("rsa: random padding: %w", err)
			}
		}
	}
	return nil
}

func encodeFixed(value *big.Int, size int) ([]byte, error) {
	if value.Sign() < 0 {
		return nil, fmt.Errorf("rsa: cannot encode a negative integer")
	}
	bytes := value.Bytes()
	if len(bytes) > size {
		return nil, fmt.Errorf("rsa: integer of %d bytes does not fit in %d bytes", len(bytes), size)
	}

	out := make([]byte, size)
	copy(out[size-len(bytes):], bytes)
	return out, nil
}
