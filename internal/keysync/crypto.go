// Package keysync implements the client side of the AccountKey exchange.
package keysync

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"

	"coursework/internal/dh"
	"coursework/internal/fileapi"
	"coursework/internal/rijndael"
	"coursework/internal/sha256"
	"coursework/internal/validation"
)

const protocol = "mai-storage/key-exchange/v1"

func Public(p *dh.Party) []byte {
	return p.PublicKey().FillBytes(make([]byte, fileapi.DHPublicSize))
}

// Transcript encodes each field as a uint16 big-endian size followed by bytes.
func Transcript(login string, x fileapi.KeyExchange) ([]byte, error) {
	if !validation.ValidLogin(login) || !validation.ValidID(x.ID) ||
		len(x.ReceiverPublic) != fileapi.DHPublicSize || len(x.SenderPublic) != fileapi.DHPublicSize {
		return nil, errors.New("invalid key exchange transcript")
	}
	var encoded []byte
	for _, field := range []string{protocol, x.ID, login, "ffdhe2048",
		"receiver", string(x.ReceiverPublic), "sender", string(x.SenderPublic)} {
		encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(field)))
		encoded = append(encoded, field...)
	}
	return encoded, nil
}

func Fingerprint(transcript []byte) string {
	sum := sha256.Sum(transcript)
	return hex.EncodeToString(sum[:])
}

func Wrap(p *dh.Party, peer, transcript, accountKey []byte) (fileapi.KeyMessage, error) {
	var msg fileapi.KeyMessage
	if len(accountKey) != fileapi.AccountKeySize {
		return msg, errors.New("invalid account key length")
	}
	box, err := exchangeBox(p, peer, transcript)
	if err != nil {
		return msg, err
	}
	msg.Nonce = make([]byte, box.NonceSize())
	if _, err := rand.Read(msg.Nonce); err != nil {
		return msg, err
	}
	msg.Payload = box.Seal(nil, msg.Nonce, accountKey, transcript)
	return msg, nil
}

func Unwrap(p *dh.Party, peer, transcript, nonce, payload []byte) ([]byte, error) {
	if len(nonce) != fileapi.KeyNonceSize || len(payload) != fileapi.KeyPayloadSize {
		return nil, errors.New("invalid encrypted account key length")
	}
	box, err := exchangeBox(p, peer, transcript)
	if err != nil {
		return nil, err
	}
	return box.Open(nil, nonce, payload, transcript)
}

func exchangeKey(p *dh.Party, peer, transcript []byte) ([]byte, error) {
	secret, err := p.Agree(new(big.Int).SetBytes(peer))
	if err != nil {
		return nil, err
	}
	defer clear(secret.Bits())
	defer p.ForgetSharedSecret()
	return dh.DeriveKey(secret, protocol+"/aes-256-gcm\x00"+string(transcript), dh.RijndaelKeySize256)
}

func exchangeBox(p *dh.Party, peer, transcript []byte) (cipher.AEAD, error) {
	key, err := exchangeKey(p, peer, transcript)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aesBlock(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

type blockAdapter struct{ *rijndael.Cipher }

func aesBlock(key []byte) (cipher.Block, error) {
	c, err := rijndael.New(rijndael.BlockSize128, rijndael.KeySize256, rijndael.AESModulus)
	if err != nil {
		return nil, err
	}
	if err := c.SetKey(key); err != nil {
		return nil, err
	}
	return blockAdapter{c}, nil
}

func (b blockAdapter) Encrypt(dst, src []byte) {
	out, err := b.Cipher.Encrypt(src[:b.BlockSize()])
	if err != nil {
		panic(err)
	}
	copy(dst[:b.BlockSize()], out)
}

func (b blockAdapter) Decrypt(dst, src []byte) {
	out, err := b.Cipher.Decrypt(src[:b.BlockSize()])
	if err != nil {
		panic(err)
	}
	copy(dst[:b.BlockSize()], out)
}
