package keysync

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/hex"
	"strings"
	"testing"

	"coursework/internal/dh"
	"coursework/internal/fileapi"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestAES256Adapter(t *testing.T) {
	decode := func(s string) []byte {
		out, err := hex.DecodeString(s)
		must(t, err)
		return out
	}
	key := decode("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	plain := decode("00112233445566778899aabbccddeeff")
	want := decode("8ea2b7ca516745bfeafc49904b496089")
	lab, err := aesBlock(key)
	must(t, err)
	standard, err := aes.NewCipher(key)
	must(t, err)
	labOut, standardOut := make([]byte, 16), make([]byte, 16)
	lab.Encrypt(labOut, plain)
	standard.Encrypt(standardOut, plain)
	if !bytes.Equal(labOut, want) || !bytes.Equal(labOut, standardOut) {
		t.Fatalf("AES-256 block vector failed: %x / %x", labOut, standardOut)
	}
	lab.Decrypt(labOut, labOut)
	if !bytes.Equal(labOut, plain) {
		t.Fatal("in-place block decryption failed")
	}
	labGCM, err := cipher.NewGCM(lab)
	must(t, err)
	standardGCM, err := cipher.NewGCM(standard)
	must(t, err)
	nonce, aad := make([]byte, 12), []byte("transcript")
	if !bytes.Equal(labGCM.Seal(nil, nonce, plain, aad), standardGCM.Seal(nil, nonce, plain, aad)) {
		t.Fatal("GCM implementations disagree")
	}
}

func TestExchangeCryptography(t *testing.T) {
	group, err := dh.NewFFDHE2048()
	must(t, err)
	a, err := dh.NewParty(group)
	must(t, err)
	defer a.Destroy()
	b, err := dh.NewParty(group)
	must(t, err)
	defer b.Destroy()
	wire := fileapi.KeyExchange{ID: strings.Repeat("a", 32), SenderPublic: Public(a), ReceiverPublic: Public(b)}
	data, err := Transcript("u", wire)
	must(t, err)
	ak, err := exchangeKey(a, Public(b), data)
	must(t, err)
	bk, err := exchangeKey(b, Public(a), data)
	must(t, err)
	if len(ak) != 32 || !bytes.Equal(ak, bk) {
		t.Fatal("derived keys differ")
	}
	account := bytes.Repeat([]byte{7}, 32)
	msg, err := Wrap(a, Public(b), data, account)
	must(t, err)
	got, err := Unwrap(b, Public(a), data, msg.Nonce, msg.Payload)
	must(t, err)
	if !bytes.Equal(got, account) {
		t.Fatal("account key round trip")
	}
	other, err := Transcript("another", wire)
	must(t, err)
	if Fingerprint(other) == Fingerprint(data) {
		t.Fatal("account change did not change fingerprint")
	}
	if _, err := Unwrap(b, Public(a), other, msg.Nonce, msg.Payload); err == nil {
		t.Fatal("accepted different transcript")
	}
	msg.Payload[0] ^= 1
	if _, err := Unwrap(b, Public(a), data, msg.Nonce, msg.Payload); err == nil {
		t.Fatal("accepted corrupted ciphertext")
	}
	if _, err := Wrap(a, make([]byte, 256), data, account); err == nil {
		t.Fatal("accepted invalid DH public value")
	}
}
