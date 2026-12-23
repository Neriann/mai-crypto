package rijndael

import (
	"coursework/internal/cipher"
	"coursework/internal/gf256"
	"fmt"
)

// Round performs one forward Rijndael round on a full state: SubBytes,
// ShiftRows, optionally MixColumns and finally AddRoundKey. The last round of
// the cipher omits MixColumns, which is selected with the final flag passed to
// [NewRound] or [Cipher.Round].
//
// The round key has the same length as the state: one four-byte word per
// state column, so roundKey[4*col+row] belongs to state row row and column col.
type Round struct {
	final bool
	field *gf256.Field
	err   error
}

var _ cipher.RoundTransformer = Round{}

// NewRound returns a forward Rijndael round that uses the AES reduction
// polynomial (0x1B) and works on any of the three supported block sizes, as
// determined by len(state). When final is true the round omits MixColumns, as
// the last round of Rijndael does.
//
// To get a round that uses the reduction polynomial a [Cipher] was configured
// with, use [Cipher.Round] instead.
func NewRound(final bool) Round {
	field, err := gf256.NewField(AESModulus)
	if err != nil {
		err = fmt.Errorf("rijndael: default reduction polynomial: %w", err)
	}
	return Round{final: final, field: field, err: err}
}

// Round returns a forward Rijndael round bound to this cipher's configured
// reduction polynomial. The block size is taken from len(state) rather than
// from the cipher, so the returned round can be applied to any supported state
// length while still using the cipher's field; unsupported lengths are
// rejected by Apply.
func (c *Cipher) Round(final bool) Round {
	return Round{final: final, field: c.field}
}

// Apply applies one round to state with roundKey and returns a fresh slice.
// The inputs are not modified. State and round key must have the same length,
// one of BlockSize128, BlockSize192 or BlockSize256.
func (r Round) Apply(state, roundKey []byte) ([]byte, error) {
	if r.err != nil {
		return nil, r.err
	}
	switch len(state) {
	case BlockSize128, BlockSize192, BlockSize256:
	default:
		return nil, fmt.Errorf("rijndael: round state must be %d, %d or %d bytes, got %d",
			BlockSize128, BlockSize192, BlockSize256, len(state))
	}
	if len(roundKey) != len(state) {
		return nil, fmt.Errorf("rijndael: round key must be %d bytes, got %d",
			len(state), len(roundKey))
	}

	out := make([]byte, len(state))
	copy(out, state)
	applyRound(r.field, tablesFor(r.field), len(state)/4, r.final, out, roundKey)
	return out, nil
}

// applyRound performs one forward Rijndael round in place: SubBytes,
// ShiftRows, MixColumns unless final, AddRoundKey.
func applyRound(f *gf256.Field, tables *sboxTables, nb int, final bool, state, roundKey []byte) {
	subBytes(state, &tables.sub)
	shiftRows(state, nb)
	if !final {
		mixColumns(f, nb, state)
	}
	addRoundKey(state, roundKey)
}
