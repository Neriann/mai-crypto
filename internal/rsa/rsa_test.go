package rsa

import (
	"bytes"
	"crypto/rand"
	"crypto_lab2/internal/numbertheory"
	"math/big"
	"testing"
)

func newTestService(t *testing.T) *Service {
	t.Helper()
	service, err := NewService(MillerRabin, 0.999, 128)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func newTestKeyPair(t *testing.T, service *Service) *PrivateKey {
	t.Helper()
	key, err := service.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestKeyGenerationProperties(t *testing.T) {
	service := newTestService(t)
	key := newTestKeyPair(t, service)

	if got, want := key.P.BitLen(), 128; got != want {
		t.Fatalf("p has %d bits, want %d", got, want)
	}
	if got, want := key.Q.BitLen(), 128; got != want {
		t.Fatalf("q has %d bits, want %d", got, want)
	}
	if key.P.Cmp(key.Q) == 0 {
		t.Fatal("p and q must differ")
	}

	product := new(big.Int).Mul(key.P, key.Q)
	if product.Cmp(key.N) != 0 {
		t.Fatal("n != p*q")
	}

	phi := new(big.Int).Mul(
		new(big.Int).Sub(key.P, big.NewInt(1)),
		new(big.Int).Sub(key.Q, big.NewInt(1)),
	)

	if key.E.Cmp(big.NewInt(PublicExponent)) != 0 {
		t.Fatalf("e = %s, want %d", key.E, PublicExponent)
	}
	if key.D.Cmp(big.NewInt(1)) <= 0 || key.D.Cmp(key.N) >= 0 {
		t.Fatalf("d = %s is outside (1, n)", key.D)
	}

	// e*d = 1 (mod phi(n)).
	product = new(big.Int).Mul(key.E, key.D)
	product.Mod(product, phi)
	if product.Cmp(big.NewInt(1)) != 0 {
		t.Fatal("e*d != 1 (mod phi(n))")
	}

	// Fermat factorization must be inapplicable.
	distance := new(big.Int).Sub(key.P, key.Q)
	distance.Abs(distance)
	if distance.Cmp(fermatSafeDistance(128)) <= 0 {
		t.Fatalf("|p-q| = %s is too small", distance)
	}

	// Wiener's attack must be inapplicable.
	bound := wienerSafeBound(key.N)
	if key.D.Cmp(bound) <= 0 {
		t.Fatalf("d = %s is not above the Wiener-safe bound %s", key.D, bound)
	}

	// The bound is stronger than the classical Wiener condition.
	classical := new(big.Int).Sqrt(new(big.Int).Sqrt(key.N))
	classical.Quo(classical, big.NewInt(3))
	if key.D.Cmp(classical) <= 0 {
		t.Fatalf("d = %s does not exceed the Wiener bound %s", key.D, classical)
	}
}

func TestAllPrimalityTests(t *testing.T) {
	kinds := []PrimalityTest{Fermat, SolovayStrassen, MillerRabin}
	for _, kind := range kinds {
		t.Run(kind.String(), func(t *testing.T) {
			service, err := NewService(kind, 0.999, 128)
			if err != nil {
				t.Fatal(err)
			}

			generator := service.KeyGenerator()
			if got, want := generator.TestName(), kind.String(); got != want {
				t.Fatalf("generator test = %q, want %q", got, want)
			}
			if got, want := generator.PrimeBits(), 128; got != want {
				t.Fatalf("generator prime bits = %d, want %d", got, want)
			}
			if got, want := generator.MinProbability(), 0.999; got != want {
				t.Fatalf("generator probability = %v, want %v", got, want)
			}

			key := newTestKeyPair(t, service)
			message := []byte("selected primality test")
			ciphertext, err := service.Encrypt(&key.PublicKey, message)
			if err != nil {
				t.Fatal(err)
			}
			plaintext, err := service.Decrypt(key, ciphertext)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(plaintext, message) {
				t.Fatalf("round trip mismatch for %s", kind)
			}
		})
	}
}

func TestRepeatedKeyGeneration(t *testing.T) {
	service := newTestService(t)
	seen := make(map[string]bool)

	for i := 0; i < 3; i++ {
		key := newTestKeyPair(t, service)
		id := key.N.String()
		if seen[id] {
			t.Fatalf("key pair %d repeats a previous modulus", i+1)
		}
		seen[id] = true
	}
}

func TestEncryptDecrypt(t *testing.T) {
	service := newTestService(t)
	key := newTestKeyPair(t, service)
	blockSize := key.Size()
	chunkSize := blockSize - 11

	random := make([]byte, 1024)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}

	messages := [][]byte{
		nil,
		[]byte("RSA"),
		bytes.Repeat([]byte{0xA5}, chunkSize),
		bytes.Repeat([]byte{0x5A}, chunkSize+1),
		random,
	}

	for _, message := range messages {
		ciphertext, err := service.Encrypt(&key.PublicKey, message)
		if err != nil {
			t.Fatalf("Encrypt(%d bytes): %v", len(message), err)
		}

		wantBlocks := (len(message) + chunkSize - 1) / chunkSize
		if wantBlocks == 0 {
			wantBlocks = 1
		}
		if got, want := len(ciphertext), wantBlocks*blockSize; got != want {
			t.Fatalf("ciphertext length = %d, want %d", got, want)
		}

		plaintext, err := service.Decrypt(key, ciphertext)
		if err != nil {
			t.Fatalf("Decrypt(%d bytes): %v", len(message), err)
		}
		if !bytes.Equal(plaintext, message) {
			t.Fatalf("round trip mismatch for a %d-byte message", len(message))
		}
	}
}

func TestPKCS1v15Encoding(t *testing.T) {
	service := newTestService(t)
	key := newTestKeyPair(t, service)
	message := []byte("PKCS#1 v1.5")

	ciphertext, err := service.Encrypt(&key.PublicKey, message)
	if err != nil {
		t.Fatal(err)
	}
	if len(ciphertext) != key.Size() {
		t.Fatalf("ciphertext has %d bytes, want %d", len(ciphertext), key.Size())
	}

	numbers := numbertheory.NewService()
	c := new(big.Int).SetBytes(ciphertext)
	m, err := numbers.ModPow(c, key.D, key.N)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := encodeFixed(m, key.Size())
	if err != nil {
		t.Fatal(err)
	}

	if encoded[0] != 0 || encoded[1] != 2 {
		t.Fatalf("block header is %02X %02X, want 00 02", encoded[0], encoded[1])
	}

	separator := -1
	for i := 2; i < len(encoded); i++ {
		if encoded[i] == 0 {
			separator = i
			break
		}
	}
	if separator < 0 {
		t.Fatal("padding separator not found")
	}
	if separator-2 < 8 {
		t.Fatalf("padding has %d bytes, want at least 8", separator-2)
	}
	if !bytes.Equal(encoded[separator+1:], message) {
		t.Fatalf("decoded message = %q, want %q", encoded[separator+1:], message)
	}
}

func TestRandomizedEncryption(t *testing.T) {
	service := newTestService(t)
	key := newTestKeyPair(t, service)
	message := []byte("same message, different padding")

	first, err := service.Encrypt(&key.PublicKey, message)
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.Encrypt(&key.PublicKey, message)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first, second) {
		t.Fatal("two encryptions of the same message are identical")
	}
}

func TestDecryptRejectsInvalidData(t *testing.T) {
	service := newTestService(t)
	key := newTestKeyPair(t, service)
	blockSize := key.Size()

	if _, err := service.Decrypt(key, nil); err == nil {
		t.Fatal("expected an error for empty ciphertext")
	}
	if _, err := service.Decrypt(key, make([]byte, blockSize+1)); err == nil {
		t.Fatal("expected an error for a malformed ciphertext length")
	}

	numbers := numbertheory.NewService()
	craft := func(encoded []byte) []byte {
		t.Helper()
		m := new(big.Int).SetBytes(encoded)
		c, err := numbers.ModPow(m, key.E, key.N)
		if err != nil {
			t.Fatal(err)
		}
		out, err := encodeFixed(c, blockSize)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	badHeader := make([]byte, blockSize)
	badHeader[1] = 1
	badHeader[blockSize-1] = 0x42
	if _, err := service.Decrypt(key, craft(badHeader)); err == nil {
		t.Fatal("expected an error for an invalid block type")
	}

	shortPadding := make([]byte, blockSize)
	shortPadding[1] = 2
	shortPadding[2] = 0
	shortPadding[blockSize-1] = 0x42
	if _, err := service.Decrypt(key, craft(shortPadding)); err == nil {
		t.Fatal("expected an error for short padding")
	}

	noSeparator := make([]byte, blockSize)
	noSeparator[1] = 2
	for i := 2; i < blockSize; i++ {
		noSeparator[i] = 0x41
	}
	if _, err := service.Decrypt(key, craft(noSeparator)); err == nil {
		t.Fatal("expected an error for a missing separator")
	}

	tooLarge := new(big.Int).Set(key.N)
	ciphertext, err := encodeFixed(tooLarge, blockSize)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Decrypt(key, ciphertext); err == nil {
		t.Fatal("expected an error for a representative not below n")
	}
}

func TestKeyValidation(t *testing.T) {
	service := newTestService(t)
	key := newTestKeyPair(t, service)

	if _, err := service.Encrypt(nil, []byte("x")); err == nil {
		t.Fatal("expected an error for a nil public key")
	}
	if _, err := service.Encrypt(&PublicKey{N: key.N}, []byte("x")); err == nil {
		t.Fatal("expected an error for a missing public exponent")
	}
	if _, err := service.Decrypt(nil, []byte("x")); err == nil {
		t.Fatal("expected an error for a nil private key")
	}

	if _, err := NewService(PrimalityTest(99), 0.999, 128); err == nil {
		t.Fatal("expected an error for an unknown primality test")
	}
	if _, err := NewService(MillerRabin, 0.49, 128); err == nil {
		t.Fatal("expected an error for a probability below 0.5")
	}
	if _, err := NewService(MillerRabin, 1, 128); err == nil {
		t.Fatal("expected an error for probability 1")
	}
	if _, err := NewService(MillerRabin, 0.999, MinPrimeBits-1); err == nil {
		t.Fatal("expected an error for a short prime")
	}
}
