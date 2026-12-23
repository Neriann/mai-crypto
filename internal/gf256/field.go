package gf256

// Field is the field GF(2^8) determined by a fixed irreducible modulus. All
// operations are unchecked: the modulus was validated by [NewField] and the
// inverse table was computed at construction time. A Field is immutable
// after construction and therefore safe for concurrent use by multiple
// goroutines.
type Field struct {
	modulus byte
	inverse [256]byte
}

// NewField returns the field GF(2^8) defined by x^8 + bits(modulus).
//
// It returns a [*ModulusError] wrapping [ErrReducibleModulus] if the modulus
// polynomial is reducible. The returned field is safe for concurrent use.
func NewField(modulus byte) (*Field, error) {
	if !isIrreducibleByte(modulus) {
		return nil, &ModulusError{Modulus: modulus}
	}
	f := &Field{modulus: modulus}
	for a := 1; a < 256; a++ {
		f.inverse[a] = inverseByte(byte(a), modulus)
	}
	return f, nil
}

// Modulus returns the modulus byte that defines the field.
func (f *Field) Modulus() byte { return f.modulus }

// Add returns the sum a + b in the field, which is a XOR b.
func (f *Field) Add(a, b byte) byte { return a ^ b }

// Mul returns the product a*b reduced modulo the field modulus.
func (f *Field) Mul(a, b byte) byte { return mulByte(a, b, f.modulus) }

// Inverse returns the multiplicative inverse of a in the field. By the AES
// convention Inverse(0) is defined to be 0; for every nonzero a,
// a*Inverse(a) == 1 holds.
func (f *Field) Inverse(a byte) byte { return f.inverse[a] }
