package dh

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"

	"coursework/internal/numbertheory"
)

// Party is one side of a Diffie-Hellman exchange. It holds the ephemeral
// private exponent, the matching public value g^x mod p and, after Agree, the shared secret.
type Party struct {
	group   *Group
	private *big.Int
	public  *big.Int
	shared  *big.Int
}

// NewParty creates a party with a fresh ephemeral private exponent chosen
// uniformly from [2, q-1] with crypto/rand.
func NewParty(group *Group) (*Party, error) {
	if err := group.validate(); err != nil {
		return nil, err
	}

	private, err := randomExponent(group.order)
	if err != nil {
		return nil, err
	}
	defer clear(private.Bits())
	return newParty(group, private)
}

// NewPartyWithPrivate creates a party with a caller-supplied private exponent.
// It exists for deterministic tests and for protocol experiments; production
// code should use NewParty, which takes the exponent from crypto/rand.
func NewPartyWithPrivate(group *Group, private *big.Int) (*Party, error) {
	if err := group.validate(); err != nil {
		return nil, err
	}
	if private == nil {
		return nil, fmt.Errorf("%w: nil", ErrInvalidPrivateKey)
	}
	if private.Cmp(two) < 0 || private.Cmp(group.order) >= 0 {
		return nil, fmt.Errorf("%w: %s is outside [2, q-1]", ErrInvalidPrivateKey, private)
	}
	return newParty(group, private)
}

func newParty(group *Group, private *big.Int) (*Party, error) {
	nt := numbertheory.Service{}
	public, err := nt.ModPow(group.base, private, group.modulus)
	if err != nil {
		return nil, err
	}
	return &Party{
		group:   group,
		private: new(big.Int).Set(private),
		public:  public,
	}, nil
}

// Group returns the group of the party.
func (p *Party) Group() *Group { return p.group }

// PrivateKey returns a copy of the private exponent.
func (p *Party) PrivateKey() *big.Int { return new(big.Int).Set(p.private) }

// PublicKey returns a copy of the public value g^x mod p.
func (p *Party) PublicKey() *big.Int { return new(big.Int).Set(p.public) }

// SharedSecret returns a copy of the agreed shared secret, or nil when Agree
// has not been called yet.
func (p *Party) SharedSecret() *big.Int {
	if p.shared == nil {
		return nil
	}
	return new(big.Int).Set(p.shared)
}

// Agree validates the peer public value and computes the shared secret
// y^x mod p. The validation is required by RFC 7919 and rejects values outside
// (1, p-1) as well as values outside the prime-order subgroup.
func (p *Party) Agree(peer *big.Int) (*big.Int, error) {
	if p == nil || p.group == nil {
		return nil, fmt.Errorf("%w: nil party", ErrInvalidGroup)
	}
	if err := p.group.validatePublic(peer); err != nil {
		return nil, err
	}

	nt := numbertheory.Service{}
	shared, err := nt.ModPow(peer, p.private, p.group.modulus)
	if err != nil {
		return nil, err
	}
	p.ForgetSharedSecret()
	p.shared = shared
	return new(big.Int).Set(shared), nil
}

// randomExponent returns a uniform integer from [2, q-1]. The candidate is
// sampled with crypto/rand from the smallest byte string that covers q and is
// rejected when it falls outside the range.
func randomExponent(q *big.Int) (*big.Int, error) {
	if q == nil || q.Cmp(big.NewInt(3)) <= 0 {
		return nil, fmt.Errorf("%w: subgroup order is too small", ErrInvalidGroup)
	}

	bitLen := q.BitLen()
	byteLen := (bitLen + 7) / 8
	excess := uint(byteLen*8 - bitLen)
	buffer := make([]byte, byteLen)
	defer clear(buffer)

	for attempt := 0; attempt < 10000; attempt++ {
		if _, err := rand.Read(buffer); err != nil {
			return nil, fmt.Errorf("dh: random exponent: %w", err)
		}

		candidate := new(big.Int).SetBytes(buffer)
		if excess > 0 {
			candidate.Rsh(candidate, excess)
		}
		if candidate.Cmp(two) < 0 || candidate.Cmp(q) >= 0 {
			continue
		}
		return candidate, nil
	}
	return nil, errors.New("dh: could not generate a private exponent")
}

// Destroy clears the party's private values and makes the party unusable.
func (p *Party) Destroy() {
	clear(p.private.Bits())
	p.private = nil
	p.ForgetSharedSecret()
	p.group = nil
}

// ForgetSharedSecret clears the internal copy retained by Agree.
func (p *Party) ForgetSharedSecret() {
	if p.shared != nil {
		clear(p.shared.Bits())
		p.shared = nil
	}
}
