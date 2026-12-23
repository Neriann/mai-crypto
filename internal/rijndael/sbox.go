package rijndael

import (
	"sync"

	"coursework/internal/gf256"
)

// sboxTables holds the forward and inverse S-boxes of one GF(2^8) field. Once
// published in the package cache a table is immutable and may be read without
// locking.
type sboxTables struct {
	sub    [256]byte
	invSub [256]byte
}

var (
	// sboxMu guards sboxCache.
	sboxMu sync.Mutex
	// sboxCache maps a modulus byte to the S-box tables of that field. The
	// tables are built lazily on first use and then shared by every cipher
	// with the same modulus.
	sboxCache = make(map[byte]*sboxTables)
)

// tablesFor returns the S-box tables for the field f, building and caching
// them on first use. It is safe for concurrent use.
func tablesFor(f *gf256.Field) *sboxTables {
	modulus := f.Modulus()
	sboxMu.Lock()
	defer sboxMu.Unlock()
	if tables, ok := sboxCache[modulus]; ok {
		return tables
	}
	tables := buildTables(f)
	sboxCache[modulus] = tables
	return tables
}

// buildTables computes the forward and inverse S-boxes of the field f.
//
// The forward S-box is s[x] = affine(inverse(x)), where affine is the AES
// affine transform over GF(2) and inverse(0) is 0 by the same convention as
// [gf256.Field.Inverse].
//
// The inverse S-box is computed independently as invS[y] =
// inverse(invAffine(y)): first the inverse affine transform is applied to y
// and then the field inverse is taken. It is deliberately not obtained by
// reversing the forward S-box.
func buildTables(f *gf256.Field) *sboxTables {
	tables := &sboxTables{}
	for x := 0; x < 256; x++ {
		tables.sub[x] = sboxAffine(f.Inverse(byte(x)))
	}
	for y := 0; y < 256; y++ {
		tables.invSub[y] = f.Inverse(invSBoxAffine(byte(y)))
	}
	return tables
}

// rotl8 rotates b left by n bits within a byte.
func rotl8(b byte, n uint) byte {
	return b<<n | b>>(8-n)
}

// sboxAffine applies the AES affine transform b ^ rotl(b,1) ^ rotl(b,2) ^
// rotl(b,3) ^ rotl(b,4) ^ 0x63 to b.
func sboxAffine(b byte) byte {
	return b ^ rotl8(b, 1) ^ rotl8(b, 2) ^ rotl8(b, 3) ^ rotl8(b, 4) ^ 0x63
}

// invSBoxAffine applies the inverse of the AES affine transform, that is
// rotl(y,1) ^ rotl(y,3) ^ rotl(y,6) ^ 0x05, to y.
func invSBoxAffine(y byte) byte {
	return rotl8(y, 1) ^ rotl8(y, 3) ^ rotl8(y, 6) ^ 0x05
}
