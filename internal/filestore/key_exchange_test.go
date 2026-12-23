package filestore

import (
	"bytes"
	"testing"
	"time"

	"coursework/internal/fileapi"
)

func TestExpireKeyExchangeOnStartup(t *testing.T) {
	cfg := newTestDatabase(t)
	dir := t.TempDir()
	store := openTest(t, dir, cfg)
	must(t, store.SaveAccount("u", []byte("account")))
	pair, err := store.Issue("u", "")
	must(t, err)
	result, err := store.KeySync().Handle(t.Context(), pair.Token, "create", "", fileapi.KeyMessage{
		RequestID: "12345678901234567890123456789012", Public: bytes.Repeat([]byte{1}, 256),
	})
	must(t, err)
	id := result.(fileapi.KeyExchange).ID
	_, err = store.db.Exec("UPDATE key_exchanges SET state='transferred',nonce=$1,payload=$2,expires_at=$3 WHERE id=$4",
		make([]byte, 12), make([]byte, 48), time.Now().Add(-time.Minute).UnixNano(), id)
	must(t, err)
	must(t, store.Close())
	store = openTest(t, dir, cfg) // startup clears expired ciphertext
	got, err := store.KeySync().Handle(t.Context(), pair.Token, "get", id, fileapi.KeyMessage{})
	must(t, err)
	x := got.(fileapi.KeyExchange)
	if x.Status != fileapi.KeyExpired || x.Nonce != nil || x.Payload != nil {
		t.Fatalf("exchange not expired and cleared: %+v", x)
	}
}
