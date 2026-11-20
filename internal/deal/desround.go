package deal

import (
	"crypto/internal/cipher"
	"crypto/internal/des"
	"fmt"
	"sync"
)

// DESRound adapts DES to the cipher.RoundTransformer interface used by DEAL.
// A DES key schedule is relatively expensive, so the expanded cipher is cached
// per 64-bit round key. The cached des.Cipher is read-only after SetKey and is
// safe for concurrent use.
type DESRound struct {
	mu    sync.Mutex
	cache map[string]*des.Cipher
}

var _ cipher.RoundTransformer = (*DESRound)(nil)

func NewDESRound() *DESRound {
	return &DESRound{cache: make(map[string]*des.Cipher)}
}

func (d *DESRound) Apply(half, roundKey []byte) ([]byte, error) {
	if len(half) != 8 {
		return nil, fmt.Errorf("deal: round input must be 8 bytes, got %d", len(half))
	}
	if len(roundKey) != 8 {
		return nil, fmt.Errorf("deal: round key must be 8 bytes, got %d", len(roundKey))
	}

	c, err := d.cipherFor(roundKey)
	if err != nil {
		return nil, err
	}
	return c.Encrypt(half)
}

func (d *DESRound) cipherFor(key []byte) (*des.Cipher, error) {
	k := string(key)

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.cache == nil {
		d.cache = make(map[string]*des.Cipher)
	}
	if c, ok := d.cache[k]; ok {
		return c, nil
	}

	c := des.New()
	if err := c.SetKey(key); err != nil {
		return nil, fmt.Errorf("deal: round DES key: %w", err)
	}
	d.cache[k] = c
	return c, nil
}
