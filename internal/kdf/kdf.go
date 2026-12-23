// Package kdf implements HMAC-SHA256 and HKDF as specified in RFC 5869.
package kdf

import (
	"coursework/internal/sha256"
	"fmt"
)

// HMAC returns the HMAC-SHA256 authentication tag for data under key.
func HMAC(key, data []byte) [sha256.Size]byte {
	if len(key) > sha256.BlockSize {
		hashed := sha256.Sum(key)
		key = hashed[:]
	}
	var inner, outer [sha256.BlockSize]byte
	for i := range inner {
		inner[i], outer[i] = 0x36, 0x5c
		if i < len(key) {
			inner[i] ^= key[i]
			outer[i] ^= key[i]
		}
	}
	d := sha256.New()
	d.Write(inner[:])
	d.Write(data)
	innerSum := d.Sum(nil)
	d.Reset()
	d.Write(outer[:])
	d.Write(innerSum)
	var out [sha256.Size]byte
	copy(out[:], d.Sum(nil))
	return out
}

// Extract returns the HKDF pseudorandom key for ikm and salt.
// A nil or empty salt is treated as Size zero bytes, where Size is 32.
func Extract(salt, ikm []byte) [sha256.Size]byte {
	if len(salt) == 0 {
		var zeros [sha256.Size]byte
		return HMAC(zeros[:], ikm)
	}
	return HMAC(salt, ikm)
}

// Expand derives length bytes using the pseudorandom key prk and context info.
// The length must be between zero and 255*sha256.Size, inclusive.
func Expand(prk, info []byte, length int) ([]byte, error) {
	if length < 0 || length > 255*sha256.Size {
		return nil, fmt.Errorf("kdf: length must be between 0 and %d, got %d", 255*sha256.Size, length)
	}
	out := make([]byte, 0, length)
	var previous []byte
	for counter := 1; len(out) < length; counter++ {
		input := make([]byte, 0, len(previous)+len(info)+1)
		input = append(input, previous...)
		input = append(input, info...)
		input = append(input, byte(counter))
		tag := HMAC(prk, input)
		previous = tag[:]
		n := min(sha256.Size, length-len(out))
		out = append(out, tag[:n]...)
	}
	return out, nil
}

// HKDF extracts a key from ikm and salt, then expands it with info to length bytes.
// The length must be between zero and 255*sha256.Size, inclusive.
func HKDF(ikm, salt, info []byte, length int) ([]byte, error) {
	prk := Extract(salt, ikm)
	return Expand(prk[:], info, length)
}
