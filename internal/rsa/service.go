// Package rsa implements the RSA cryptosystem with a nested key-generation
// service. Encryption and decryption use the EME-PKCS1-v1_5 encoding from
// RFC 8017 and transparently split long inputs into RSA-sized blocks.
package rsa

import (
	"crypto_lab2/internal/numbertheory"
	"fmt"
	"math/big"
)

// Service performs RSA encryption and decryption and owns the nested
// key-generation service.
type Service struct {
	numbers      *numbertheory.Service
	keyGenerator *KeyGenerator
}

// NewService creates the RSA service. The three arguments are delegated to the
// nested key-generator constructor: the probabilistic test, the minimum
// primality probability in [0.5, 1) and the bit length of each generated prime
// candidate.
func NewService(test PrimalityTest, minProbability float64, primeBits int) (*Service, error) {
	keyGenerator, err := NewKeyGenerator(test, minProbability, primeBits)
	if err != nil {
		return nil, err
	}
	return &Service{
		numbers:      numbertheory.NewService(),
		keyGenerator: keyGenerator,
	}, nil
}

// KeyGenerator returns the nested key-generation service.
func (s *Service) KeyGenerator() *KeyGenerator {
	return s.keyGenerator
}

// GenerateKeyPair generates a key pair through the nested service.
func (s *Service) GenerateKeyPair() (*PrivateKey, error) {
	return s.keyGenerator.GenerateKeyPair()
}

// Encrypt encrypts arbitrary data. The plaintext is split into chunks of
// k-11 bytes, where k is the modulus size, and every chunk is encrypted as a
// separate PKCS#1 v1.5 block. An empty plaintext still produces one block.
func (s *Service) Encrypt(publicKey *PublicKey, plaintext []byte) ([]byte, error) {
	if err := validatePublicKey(publicKey); err != nil {
		return nil, err
	}

	blockSize := publicKey.Size()
	if blockSize < 11 {
		return nil, fmt.Errorf("rsa: modulus of %d bytes is too short for PKCS#1 v1.5", blockSize)
	}
	chunkSize := blockSize - 11

	if len(plaintext) == 0 {
		return s.encryptBlock(publicKey, nil)
	}

	blocks := (len(plaintext) + chunkSize - 1) / chunkSize
	ciphertext := make([]byte, 0, blocks*blockSize)
	for offset := 0; offset < len(plaintext); offset += chunkSize {
		end := offset + chunkSize
		if end > len(plaintext) {
			end = len(plaintext)
		}

		block, err := s.encryptBlock(publicKey, plaintext[offset:end])
		if err != nil {
			return nil, err
		}
		ciphertext = append(ciphertext, block...)
	}
	return ciphertext, nil
}

// Decrypt decrypts data produced by Encrypt.
func (s *Service) Decrypt(privateKey *PrivateKey, ciphertext []byte) ([]byte, error) {
	if err := validatePrivateKey(privateKey); err != nil {
		return nil, err
	}

	blockSize := privateKey.Size()
	if blockSize < 11 {
		return nil, fmt.Errorf("rsa: modulus of %d bytes is too short for PKCS#1 v1.5", blockSize)
	}
	if len(ciphertext) == 0 {
		return nil, fmt.Errorf("rsa: ciphertext must not be empty")
	}
	if len(ciphertext)%blockSize != 0 {
		return nil, fmt.Errorf("rsa: ciphertext length %d is not a multiple of block size %d",
			len(ciphertext), blockSize)
	}

	plaintext := make([]byte, 0, len(ciphertext))
	for offset := 0; offset < len(ciphertext); offset += blockSize {
		block, err := s.decryptBlock(privateKey, ciphertext[offset:offset+blockSize])
		if err != nil {
			return nil, fmt.Errorf("rsa: block %d: %w", offset/blockSize, err)
		}
		plaintext = append(plaintext, block...)
	}
	return plaintext, nil
}

func validatePublicKey(key *PublicKey) error {
	if key == nil {
		return fmt.Errorf("rsa: public key must not be nil")
	}
	if key.N == nil || key.E == nil {
		return fmt.Errorf("rsa: public key components must not be nil")
	}
	if key.N.Sign() <= 0 || key.N.Bit(0) == 0 {
		return fmt.Errorf("rsa: modulus must be a positive odd integer")
	}
	if key.E.Cmp(big.NewInt(2)) <= 0 || key.E.Bit(0) == 0 {
		return fmt.Errorf("rsa: public exponent must be an odd integer greater than 2")
	}
	if key.E.Cmp(key.N) >= 0 {
		return fmt.Errorf("rsa: public exponent must be smaller than the modulus")
	}
	return nil
}

func validatePrivateKey(key *PrivateKey) error {
	if key == nil {
		return fmt.Errorf("rsa: private key must not be nil")
	}
	if err := validatePublicKey(&key.PublicKey); err != nil {
		return err
	}
	if key.D == nil || key.D.Sign() <= 0 {
		return fmt.Errorf("rsa: private exponent must be positive")
	}
	if key.D.Cmp(key.N) >= 0 {
		return fmt.Errorf("rsa: private exponent must be smaller than the modulus")
	}
	return nil
}
