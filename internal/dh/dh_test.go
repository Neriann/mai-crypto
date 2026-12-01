package dh

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"os"
	"strings"
	"testing"
)

func mustBig(t *testing.T, value string) *big.Int {
	t.Helper()
	n, ok := new(big.Int).SetString(value, 10)
	if !ok {
		t.Fatalf("invalid integer %q", value)
	}
	return n
}

// smallGroup returns the 47/2 safe-prime group, which is small enough for
// hand-computed expectations: p = 47, q = 23, g = 2.
func smallGroup(t *testing.T) *Group {
	t.Helper()
	group, err := NewGroup("test-47", big.NewInt(47), big.NewInt(2))
	if err != nil {
		t.Fatal(err)
	}
	return group
}

func TestNewFFDHE2048(t *testing.T) {
	group, err := NewFFDHE2048()
	if err != nil {
		t.Fatal(err)
	}
	if group.Name() != "ffdhe2048" {
		t.Fatalf("name = %q", group.Name())
	}
	if group.BitLen() != 2048 {
		t.Fatalf("modulus bit length = %d, want 2048", group.BitLen())
	}
	if group.Generator().Cmp(big.NewInt(2)) != 0 {
		t.Fatalf("generator = %s, want 2", group.Generator())
	}
	expectedOrder := new(big.Int).Sub(group.Modulus(), big.NewInt(1))
	expectedOrder.Rsh(expectedOrder, 1)
	if group.Order().Cmp(expectedOrder) != 0 {
		t.Fatal("order is not (p-1)/2")
	}
	// The RFC 7919 safe prime is congruent to 7 modulo 8, so 2 belongs to the
	// subgroup of order q.
	if new(big.Int).Mod(group.Modulus(), big.NewInt(8)).Int64() != 7 {
		t.Fatal("ffdhe2048 modulus is not 7 mod 8")
	}
	hexModulus := group.Modulus().Text(16)
	if len(hexModulus) != 512 {
		t.Fatalf("hex modulus has %d digits, want 512", len(hexModulus))
	}
	if !strings.HasPrefix(hexModulus, "ffffffffffffffffadf85458a2bb4a9a") ||
		!strings.HasSuffix(hexModulus, "ffffffffffffffff") {
		t.Fatal("modulus does not match the RFC 7919 ffdhe2048 constant")
	}
	if !strings.HasPrefix(group.Order().Text(16), "7fffffffffffffff") {
		t.Fatal("order does not match the RFC 7919 ffdhe2048 constant")
	}
	if err := group.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
}

func TestNewFFDHE2048Copies(t *testing.T) {
	group, err := NewFFDHE2048()
	if err != nil {
		t.Fatal(err)
	}
	modulus := group.Modulus()
	modulus.SetInt64(1)
	if group.Modulus().Cmp(big.NewInt(1)) == 0 {
		t.Fatal("Modulus returned an aliased value")
	}
	base := group.Generator()
	base.SetInt64(0)
	if group.Generator().Sign() == 0 {
		t.Fatal("Generator returned an aliased value")
	}
}

func TestNewGroupRejectsInvalidParameters(t *testing.T) {
	tests := []struct {
		name    string
		nameArg string
		modulus *big.Int
		base    *big.Int
	}{
		{"nil-modulus", "g", nil, big.NewInt(2)},
		{"nil-base", "g", big.NewInt(47), nil},
		{"empty-name", "", big.NewInt(47), big.NewInt(2)},
		{"even-modulus", "g", big.NewInt(46), big.NewInt(2)},
		{"small-modulus", "g", big.NewInt(3), big.NewInt(2)},
		{"negative-modulus", "g", big.NewInt(-47), big.NewInt(2)},
		{"unit-base", "g", big.NewInt(47), big.NewInt(1)},
		{"zero-base", "g", big.NewInt(47), big.NewInt(0)},
		{"base-minus-one", "g", big.NewInt(47), big.NewInt(46)},
		{"base-too-large", "g", big.NewInt(47), big.NewInt(47)},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewGroup(test.nameArg, test.modulus, test.base); !errors.Is(err, ErrInvalidGroup) {
				t.Fatalf("error = %v, want ErrInvalidGroup", err)
			}
		})
	}
}

func TestGroupValidate(t *testing.T) {
	group := smallGroup(t)
	if err := group.Validate(); err != nil {
		t.Fatalf("Validate(47/2): %v", err)
	}

	invalid := []struct {
		name    string
		modulus int64
		base    int64
	}{
		{"composite-modulus", 15, 2},
		{"base-not-in-subgroup", 47, 5},
		{"composite-subgroup-order", 49, 3},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			group, err := NewGroup("invalid", big.NewInt(test.modulus), big.NewInt(test.base))
			if err != nil {
				t.Fatalf("NewGroup: %v", err)
			}
			if err := group.Validate(); !errors.Is(err, ErrInvalidGroup) {
				t.Fatalf("Validate error = %v, want ErrInvalidGroup", err)
			}
		})
	}

	var nilGroup *Group
	if err := nilGroup.Validate(); !errors.Is(err, ErrInvalidGroup) {
		t.Fatalf("nil group Validate error = %v", err)
	}
}

func TestPartyAgreementKnownValues(t *testing.T) {
	group := smallGroup(t)
	alice, err := NewPartyWithPrivate(group, big.NewInt(3))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := NewPartyWithPrivate(group, big.NewInt(5))
	if err != nil {
		t.Fatal(err)
	}

	// 2^3 = 8 and 2^5 = 32 modulo 47; the shared secret is 32^3 = 8^5 = 9.
	if alice.PublicKey().Cmp(big.NewInt(8)) != 0 {
		t.Fatalf("alice public = %s, want 8", alice.PublicKey())
	}
	if bob.PublicKey().Cmp(big.NewInt(32)) != 0 {
		t.Fatalf("bob public = %s, want 32", bob.PublicKey())
	}

	aliceSecret, err := alice.Agree(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	bobSecret, err := bob.Agree(alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if aliceSecret.Cmp(big.NewInt(9)) != 0 || bobSecret.Cmp(big.NewInt(9)) != 0 {
		t.Fatalf("shared secrets = %s and %s, want 9", aliceSecret, bobSecret)
	}
	if alice.SharedSecret().Cmp(bob.SharedSecret()) != 0 {
		t.Fatal("stored shared secrets differ")
	}
}

func TestNewPartyWithPrivateRejectsInvalid(t *testing.T) {
	group := smallGroup(t)
	for _, private := range []*big.Int{nil, big.NewInt(-1), big.NewInt(0), big.NewInt(1), big.NewInt(23), big.NewInt(24)} {
		if _, err := NewPartyWithPrivate(group, private); !errors.Is(err, ErrInvalidPrivateKey) {
			t.Fatalf("NewPartyWithPrivate(%v) error = %v, want ErrInvalidPrivateKey", private, err)
		}
	}
	var nilGroup *Group
	if _, err := NewPartyWithPrivate(nilGroup, big.NewInt(2)); !errors.Is(err, ErrInvalidGroup) {
		t.Fatalf("nil group error = %v, want ErrInvalidGroup", err)
	}
}

func TestAgreeRejectsInvalidPeers(t *testing.T) {
	group := smallGroup(t)
	party, err := NewPartyWithPrivate(group, big.NewInt(3))
	if err != nil {
		t.Fatal(err)
	}

	invalid := []*big.Int{
		nil,
		big.NewInt(-5),
		big.NewInt(0),
		big.NewInt(1),
		big.NewInt(46), // p-1: outside (1, p-1)
		big.NewInt(47), // p
		big.NewInt(48),
		big.NewInt(5), // in range but outside the subgroup of order 23
	}
	for _, peer := range invalid {
		if _, err := party.Agree(peer); !errors.Is(err, ErrInvalidPublicKey) {
			t.Fatalf("Agree(%v) error = %v, want ErrInvalidPublicKey", peer, err)
		}
	}
	if party.SharedSecret() != nil {
		t.Fatal("shared secret was stored after a rejected peer")
	}
}

func TestPartyAccessorsReturnCopies(t *testing.T) {
	group := smallGroup(t)
	party, err := NewPartyWithPrivate(group, big.NewInt(7))
	if err != nil {
		t.Fatal(err)
	}
	private := party.PrivateKey()
	private.SetInt64(1)
	if party.PrivateKey().Cmp(big.NewInt(1)) == 0 {
		t.Fatal("PrivateKey returned an aliased value")
	}
	public := party.PublicKey()
	public.SetInt64(0)
	if party.PublicKey().Sign() == 0 {
		t.Fatal("PublicKey returned an aliased value")
	}
}

func TestRandomPartiesAgree(t *testing.T) {
	group, err := NewFFDHE2048()
	if err != nil {
		t.Fatal(err)
	}
	alice, err := NewParty(group)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := NewParty(group)
	if err != nil {
		t.Fatal(err)
	}
	if alice.PublicKey().Cmp(bob.PublicKey()) == 0 {
		t.Fatal("two random parties produced the same public value")
	}

	aliceSecret, err := alice.Agree(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	bobSecret, err := bob.Agree(alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if aliceSecret.Cmp(bobSecret) != 0 {
		t.Fatal("shared secrets differ")
	}
}

func TestHandshakeOverPipes(t *testing.T) {
	group := smallGroup(t)

	aliceToBobReader, aliceToBobWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	bobToAliceReader, bobToAliceWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		aliceToBobReader.Close()
		aliceToBobWriter.Close()
		bobToAliceReader.Close()
		bobToAliceWriter.Close()
	}()

	type result struct {
		party *Party
		err   error
	}
	results := make(chan result, 2)
	run := func(conn *Conn) {
		party, err := Handshake(conn, group)
		results <- result{party, err}
	}
	go run(NewConn(bobToAliceReader, aliceToBobWriter))
	go run(NewConn(aliceToBobReader, bobToAliceWriter))

	alice := <-results
	bob := <-results
	if alice.err != nil || bob.err != nil {
		t.Fatalf("handshake errors: %v, %v", alice.err, bob.err)
	}
	if alice.party.SharedSecret() == nil || bob.party.SharedSecret() == nil {
		t.Fatal("shared secret was not derived")
	}
	if alice.party.SharedSecret().Cmp(bob.party.SharedSecret()) != 0 {
		t.Fatal("handshake produced different shared secrets")
	}
}

func TestHandshakeRejectsInvalidPeer(t *testing.T) {
	group := smallGroup(t)
	conn := NewConn(strings.NewReader("PUB 01\n"), &bytes.Buffer{})
	if _, err := Handshake(conn, group); !errors.Is(err, ErrInvalidPublicKey) {
		t.Fatalf("handshake error = %v, want ErrInvalidPublicKey", err)
	}

	conn = NewConn(strings.NewReader("XYZ 08\n"), &bytes.Buffer{})
	if _, err := Handshake(conn, group); !errors.Is(err, ErrProtocol) {
		t.Fatalf("handshake error = %v, want ErrProtocol", err)
	}
}

func TestConnMessages(t *testing.T) {
	var buffer bytes.Buffer
	conn := NewConn(&buffer, &buffer)

	public := big.NewInt(0x1234)
	if err := conn.WritePublic(public); err != nil {
		t.Fatal(err)
	}
	got, err := conn.ReadPublic()
	if err != nil {
		t.Fatal(err)
	}
	if got.Cmp(public) != 0 {
		t.Fatalf("public = %s, want %s", got, public)
	}

	buffer.Reset()
	if err := conn.WriteMessage("OK", nil); err != nil {
		t.Fatal(err)
	}
	payload, err := conn.ReadMessage("OK")
	if err != nil {
		t.Fatal(err)
	}
	if len(payload) != 0 {
		t.Fatalf("payload = %x, want empty", payload)
	}

	if err := conn.WriteMessage("bad", []byte{1}); !errors.Is(err, ErrProtocol) {
		t.Fatalf("invalid label error = %v, want ErrProtocol", err)
	}
	if _, err := conn.ReadMessage("OTHER"); !errors.Is(err, ErrProtocol) {
		t.Fatalf("wrong label error = %v, want ErrProtocol", err)
	}

	malformed := []string{"\n", "PUB 0x12\n", "PUB zz\n", "pub 12\n", "PUB\n\n"}
	for _, input := range malformed {
		conn := NewConn(strings.NewReader(input), io.Discard)
		if _, err := conn.ReadPublic(); !errors.Is(err, ErrProtocol) {
			t.Fatalf("ReadPublic(%q) error = %v, want ErrProtocol", input, err)
		}
	}

	if _, err := NewConn(strings.NewReader("PUB 12"), io.Discard).ReadPublic(); !errors.Is(err, ErrProtocol) {
		t.Fatalf("truncated message error = %v, want ErrProtocol", err)
	}
	if err := NewConn(strings.NewReader(""), nil).WritePublic(public); !errors.Is(err, ErrProtocol) {
		t.Fatalf("nil writer error = %v, want ErrProtocol", err)
	}
}

func TestDeriveKeysKnownAnswers(t *testing.T) {
	// Deterministic vectors for the shared secret 9 of the 47/2 group; they
	// lock the HKDF-SHA256 integration and the context labels.
	secret := big.NewInt(9)
	tests := []struct {
		name   string
		derive func(*big.Int) ([]byte, error)
		want   string
	}{
		{"des", DeriveDESKey, "fb9a3f672048e9a0"},
		{"rijndael-128", func(s *big.Int) ([]byte, error) { return DeriveRijndaelKey(s, RijndaelKeySize128) },
			"cecb572c4f930303e4de3cfcebb29045"},
		{"rijndael-256", func(s *big.Int) ([]byte, error) { return DeriveRijndaelKey(s, RijndaelKeySize256) },
			"33cc740853a54ddccacfffc31cfcc751e7429d65203866563217b18e3d40723b"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			key, err := test.derive(secret)
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(key); got != test.want {
				t.Fatalf("key = %s, want %s", got, test.want)
			}
		})
	}
}

func TestDeriveKeys(t *testing.T) {
	secret := big.NewInt(9)

	desKey, err := DeriveDESKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	if len(desKey) != DESKeySize {
		t.Fatalf("DES key length = %d, want %d", len(desKey), DESKeySize)
	}

	rijndaelKeys := make(map[int][]byte)
	for _, size := range []int{RijndaelKeySize128, RijndaelKeySize192, RijndaelKeySize256} {
		key, err := DeriveRijndaelKey(secret, size)
		if err != nil {
			t.Fatal(err)
		}
		if len(key) != size {
			t.Fatalf("Rijndael key length = %d, want %d", len(key), size)
		}
		rijndaelKeys[size] = key
	}
	if bytes.Equal(rijndaelKeys[RijndaelKeySize128], rijndaelKeys[RijndaelKeySize256][:16]) {
		t.Fatal("different context labels must produce independent keys")
	}

	again, err := DeriveDESKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(desKey, again) {
		t.Fatal("key derivation is not deterministic")
	}
}

func TestDeriveKeysMatchBetweenParties(t *testing.T) {
	group := smallGroup(t)
	alice, err := NewPartyWithPrivate(group, big.NewInt(3))
	if err != nil {
		t.Fatal(err)
	}
	bob, err := NewPartyWithPrivate(group, big.NewInt(5))
	if err != nil {
		t.Fatal(err)
	}
	aliceSecret, err := alice.Agree(bob.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	bobSecret, err := bob.Agree(alice.PublicKey())
	if err != nil {
		t.Fatal(err)
	}

	for _, derive := range []func(*big.Int) ([]byte, error){
		DeriveDESKey,
		func(secret *big.Int) ([]byte, error) { return DeriveRijndaelKey(secret, RijndaelKeySize128) },
		func(secret *big.Int) ([]byte, error) { return DeriveRijndaelKey(secret, RijndaelKeySize256) },
	} {
		aliceKey, err := derive(aliceSecret)
		if err != nil {
			t.Fatal(err)
		}
		bobKey, err := derive(bobSecret)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(aliceKey, bobKey) {
			t.Fatal("parties derived different keys")
		}
	}
}

func TestDeriveKeyErrors(t *testing.T) {
	for _, secret := range []*big.Int{nil, big.NewInt(0), big.NewInt(-5)} {
		if _, err := DeriveDESKey(secret); err == nil {
			t.Fatalf("DeriveDESKey(%v): expected an error", secret)
		}
	}
	if _, err := DeriveKey(big.NewInt(9), "", 16); err == nil {
		t.Fatal("empty context: expected an error")
	}
	for _, size := range []int{-1, 0, 15, 17, 20, 33} {
		if _, err := DeriveRijndaelKey(big.NewInt(9), size); err == nil {
			t.Fatalf("Rijndael key size %d: expected an error", size)
		}
	}
	if _, err := DeriveKey(big.NewInt(9), "lab", 255*32+1); err == nil {
		t.Fatal("oversized key: expected an error")
	}
}

func TestRandomExponentRange(t *testing.T) {
	group := smallGroup(t)
	seen := make(map[int64]bool)
	for i := 0; i < 64; i++ {
		party, err := NewParty(group)
		if err != nil {
			t.Fatal(err)
		}
		value := party.PrivateKey().Int64()
		if value < 2 || value >= 23 {
			t.Fatalf("private exponent %d is outside [2, 22]", value)
		}
		seen[value] = true
	}
	if len(seen) < 2 {
		t.Fatal("random exponents are not random")
	}
}

func TestRandomExponentBounds(t *testing.T) {
	value, err := randomExponent(big.NewInt(23))
	if err != nil {
		t.Fatal(err)
	}
	if value.Cmp(big.NewInt(2)) < 0 || value.Cmp(big.NewInt(23)) >= 0 {
		t.Fatalf("randomExponent(23) = %s", value)
	}
	if _, err := randomExponent(big.NewInt(3)); !errors.Is(err, ErrInvalidGroup) {
		t.Fatalf("randomExponent(3) error = %v, want ErrInvalidGroup", err)
	}
	if _, err := randomExponent(nil); !errors.Is(err, ErrInvalidGroup) {
		t.Fatalf("randomExponent(nil) error = %v, want ErrInvalidGroup", err)
	}
}
