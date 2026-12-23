package filestore

import (
	"bytes"
	"testing"
	"time"

	"coursework/internal/fileapi"
)

func TestExpireKeyExchangeOnStartup(t *testing.T) {
	dir := t.TempDir()
	store := openTest(t, dir)
	must(t, store.SaveAccount("u", []byte("account")))
	pair, err := store.Issue("u", "")
	must(t, err)
	result, err := store.KeySync().Handle(pair.Token, "create", "", fileapi.KeyMessage{
		RequestID: "12345678901234567890123456789012", Public: bytes.Repeat([]byte{1}, 256),
	})
	must(t, err)
	id := result.(fileapi.KeyExchange).ID
	_, err = store.db.Exec("UPDATE key_exchanges SET state='transferred',nonce=?,payload=?,expires_at=? WHERE id=?",
		make([]byte, 12), make([]byte, 48), time.Now().Add(-time.Minute).UnixNano(), id)
	must(t, err)
	must(t, store.Close())
	store = openTest(t, dir) // startup clears expired ciphertext
	got, err := store.KeySync().Handle(pair.Token, "get", id, fileapi.KeyMessage{})
	must(t, err)
	x := got.(fileapi.KeyExchange)
	if x.Status != fileapi.KeyExpired || x.Nonce != nil || x.Payload != nil {
		t.Fatalf("exchange not expired and cleared: %+v", x)
	}
}
