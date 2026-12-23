package fileclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"coursework/internal/fileapi"
	"coursework/internal/fileserver"
	"coursework/internal/filestore"
	"coursework/internal/server/service"
	"coursework/internal/teststore"
)

func TestAccountKeySyncAndFileTransfer(t *testing.T) {
	database := teststore.New(t)
	ctx := t.Context()
	dir := t.TempDir()
	store, err := database.Open(dir)
	check(t, err)
	defer store.Close()
	handler := fileserver.New(store)
	var observed bytes.Buffer
	connect := func(state, login string) (*Client, string) {
		t.Setenv("MAI_STATE", state)
		c, err := New("https://example.test")
		check(t, err)
		pair, err := store.Issue(login, "")
		check(t, err)
		c.saveSession(login, pair)
		t.Cleanup(func() { c.forget(pair.Token) })
		c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
			if r.Body != nil {
				data, err := io.ReadAll(r.Body)
				if err != nil {
					return nil, err
				}
				observed.Write(data)
				r.Body = io.NopCloser(bytes.NewReader(data))
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			observed.Write(rec.Body.Bytes())
			return rec.Result(), nil
		})
		return c, pair.Token
	}
	check(t, service.NewAuth(store).Register(t.Context(), "alice", "test-password"))
	check(t, store.SaveAccount("bob", make([]byte, 48)))
	a, ta := connect(filepath.Join(t.TempDir(), "a"), "alice")
	b, tb := connect(filepath.Join(t.TempDir(), "b"), "alice")
	outsider, foreign := connect(filepath.Join(t.TempDir(), "foreign"), "bob")
	unbound, third := connect(filepath.Join(t.TempDir(), "third"), "alice")
	check(t, a.InitAccountKey(ctx, ta))
	key, err := a.accountKey(ta)
	check(t, err)
	defer clear(key)
	assertNoKey := func(data []byte) {
		t.Helper()
		if bytes.Contains(data, key) || bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(key))) ||
			bytes.Contains(data, []byte(hex.EncodeToString(key))) {
			t.Fatal("clear account key exposed")
		}
	}
	db := database.Connect(t)
	assertDatabase := func() {
		rows, err := db.QueryContext(ctx, `
            SELECT to_jsonb(t)::text FROM users t UNION ALL
            SELECT to_jsonb(t)::text FROM sessions t UNION ALL
            SELECT to_jsonb(t)::text FROM refresh_tokens t UNION ALL
            SELECT to_jsonb(t)::text FROM operations t UNION ALL
            SELECT to_jsonb(t)::text FROM protection t UNION ALL
            SELECT to_jsonb(t)::text FROM key_exchanges t`)
		check(t, err)
		defer rows.Close()
		for rows.Next() {
			var data []byte
			check(t, rows.Scan(&data))
			assertNoKey(data)
		}
		check(t, rows.Err())
	}
	if err := a.InitAccountKey(ctx, ta); err == nil {
		t.Fatal("overwrote the existing key")
	}
	if err := b.InitAccountKey(ctx, tb); !errors.Is(err, ErrAccountKeyExists) {
		t.Fatalf("second client should sync the first key: %v", err)
	}
	if err := b.AccountKeyStatus(tb); !errors.Is(err, ErrAccountKeyMissing) {
		t.Fatalf("second client unexpectedly saved a key: %v", err)
	}
	work := t.TempDir()
	source := filepath.Join(work, "source")
	plaintext := bytes.Repeat([]byte("test file\n"), 300)
	check(t, os.WriteFile(source, plaintext, 0600))
	for _, alg := range []string{"macguffin", "magenta"} {
		check(t, a.UploadAccountFile(ctx, ta, alg, alg, source))
	}
	legacyKey := bytes.Repeat([]byte{9}, 16)
	check(t, a.UploadFile(ctx, ta, "legacy", "magenta", legacyKey, source))
	request, err := b.StartKeySync(ctx, tb)
	check(t, err)
	id := request.ID
	list, err := a.KeyRequests(ctx, ta)
	check(t, err)
	if len(list) != 1 || list[0].ID != id {
		t.Fatal("unexpected pending exchanges", list)
	}
	httpError := func(err error, status int) {
		t.Helper()
		var response *ResponseError
		if !errors.As(err, &response) || response.Status != status {
			t.Fatalf("got %v, want HTTP %d", err, status)
		}
	}
	_, err = outsider.KeySyncStatus(ctx, foreign, id)
	httpError(err, 404)
	httpError(outsider.CancelKeySync(ctx, foreign, id), http.StatusNotFound)
	_, err = unbound.KeySyncStatus(ctx, third, id)
	httpError(err, 404)
	own, err := a.AcceptKeySync(ctx, ta, id)
	check(t, err)
	if err := b.ConfirmKeySync(ctx, tb, id, own.Fingerprint); err == nil {
		t.Fatal("received key before checking local fingerprint")
	}
	before, err := b.getKeySync(ctx, tb, id)
	check(t, err)
	if before.Status != fileapi.KeyAccepted || before.Payload != nil {
		t.Fatal("sender transmitted without confirmation")
	}
	httpError(b.keyRequest(ctx, tb, "POST", "/"+id+"/payload", &fileapi.KeyMessage{
		Nonce: make([]byte, 12), Payload: make([]byte, 48),
	}, http.StatusNoContent, nil), 409)
	peer, err := b.KeySyncStatus(ctx, tb, id)
	check(t, err)
	if peer.Fingerprint != own.Fingerprint || len(peer.Fingerprint) != 64 {
		t.Fatal("fingerprints do not match")
	}
	check(t, a.ConfirmKeySync(ctx, ta, id, peer.Fingerprint))
	wire, err := b.getKeySync(ctx, tb, id)
	check(t, err)
	if wire.Status != fileapi.KeyTransferred || len(wire.Payload) != 48 {
		t.Fatal("missing encrypted key")
	}
	if err := b.AccountKeyStatus(tb); !errors.Is(err, ErrAccountKeyMissing) {
		t.Fatalf("received a key before confirmation: %v", err)
	}
	assertDatabase()
	msg := fileapi.KeyMessage{Nonce: wire.Nonce, Payload: wire.Payload}
	replay := func(message fileapi.KeyMessage) error {
		return a.keyRequest(ctx, ta, "POST", "/"+id+"/payload", &message, http.StatusNoContent, nil)
	}
	check(t, replay(msg))
	msg.Payload = bytes.Clone(msg.Payload)
	msg.Payload[0] ^= 1
	httpError(replay(msg), 409)
	check(t, b.ConfirmKeySync(ctx, tb, id, own.Fingerprint))
	check(t, b.keyRequest(ctx, tb, "POST", "/"+id+"/complete", nil, http.StatusNoContent, nil))
	check(t, replay(fileapi.KeyMessage{Nonce: wire.Nonce, Payload: wire.Payload}))
	finished, err := b.getKeySync(ctx, tb, id)
	check(t, err)
	if finished.Status != fileapi.KeyCompleted || finished.Payload != nil || finished.Nonce != nil {
		t.Fatal("exchange did not clear ciphertext")
	}
	check(t, a.Logout(ctx, ta))
	check(t, b.Logout(ctx, tb))
	b, tb = connect(b.state, "alice")
	loaded, err := b.accountKey(tb)
	check(t, err)
	defer clear(loaded)
	if !bytes.Equal(loaded, key) {
		t.Fatal("client restart changed key")
	}
	for _, name := range []string{"macguffin", "magenta", "legacy"} {
		destination := filepath.Join(work, name)
		if name == "legacy" {
			check(t, b.DownloadFile(ctx, tb, name, "magenta", legacyKey, destination))
		} else {
			check(t, b.DownloadAccountFile(ctx, tb, name, destination))
		}
		got, err := os.ReadFile(destination)
		check(t, err)
		if !bytes.Equal(got, plaintext) {
			t.Fatalf("downloaded %s differs", name)
		}
	}
	check(t, store.Close())
	assertNoKey(observed.Bytes())
	assertDatabase()
	for _, name := range []string{"rotation.key", "files/alice/macguffin", "files/alice/magenta"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		check(t, err)
		assertNoKey(data)
	}
}

func TestKeySyncMismatchAndCancellation(t *testing.T) {
	store, err := teststore.New(t).Open(t.TempDir())
	check(t, err)
	defer store.Close()
	check(t, service.NewAuth(store).Register(t.Context(), "u", "test-password"))
	h := fileserver.New(store)
	connect := func() (*Client, string) {
		c := isolated(t)
		c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			return rec.Result(), nil
		})
		p, err := store.Issue("u", "")
		check(t, err)
		c.saveSession("u", p)
		t.Cleanup(func() { c.forget(p.Token) })
		return c, p.Token
	}
	ctx := t.Context()
	a, ta := connect()
	b, tb := connect()
	check(t, a.InitAccountKey(ctx, ta))
	request, err := b.StartKeySync(ctx, tb)
	check(t, err)
	id := request.ID
	_, err = a.AcceptKeySync(ctx, ta, id)
	check(t, err)
	if err := a.ConfirmKeySync(ctx, ta, id, strings.Repeat("0", 64)); err == nil {
		t.Fatal("confirmed with mismatching fingerprint")
	}
	wire, err := b.getKeySync(ctx, tb, id)
	check(t, err)
	if wire.Status != fileapi.KeyCancelled || wire.Payload != nil {
		t.Fatal("mismatch did not cancel before transmission")
	}
	request, err = b.StartKeySync(ctx, tb)
	check(t, err)
	id = request.ID
	pollCtx, bounded := context.WithTimeout(ctx, 3*time.Second)
	defer bounded()
	polling := make(chan struct{})
	original := b.http.Transport
	b.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		reply, err := original.RoundTrip(r)
		if r.Method == http.MethodGet && r.URL.Path == fileapi.KeyExchanges+"/"+id {
			select {
			case <-polling:
			default:
				close(polling)
			}
		}
		return reply, err
	})
	done := make(chan error, 1)
	go func() {
		_, err := b.WaitKeyFingerprint(pollCtx, tb, id)
		done <- err
	}()
	select {
	case <-polling:
	case <-pollCtx.Done():
		t.Fatal("receiver did not start polling")
	}
	check(t, b.CancelKeySync(ctx, tb, id))
	check(t, b.CancelKeySync(ctx, tb, id))
	select {
	case <-done:
	case <-pollCtx.Done():
		t.Fatal("poll did not stop after cancellation")
	}
	wire, err = b.getKeySync(ctx, tb, id)
	check(t, err)
	if wire.Status != fileapi.KeyCancelled {
		t.Fatal("cancel did not persist")
	}
}

func TestAccountKeyInitializationIsAtomic(t *testing.T) {
	store, err := teststore.New(t).Open(t.TempDir())
	check(t, err)
	defer store.Close()
	check(t, service.NewAuth(store).Register(t.Context(), "alice", "test-password"))
	h := fileserver.New(store)
	a, ta := initializationClient(t, store, h, "alice")
	b, tb := initializationClient(t, store, h, "alice")

	start := make(chan struct{})
	result := make(chan error, 2)
	init := func(client *Client, token string) {
		<-start
		result <- client.InitAccountKey(t.Context(), token)
	}
	go init(a, ta)
	go init(b, tb)
	close(start)
	var succeeded, rejected int
	for range 2 {
		switch err := <-result; {
		case err == nil:
			succeeded++
		case errors.Is(err, ErrAccountKeyExists):
			rejected++
		default:
			t.Fatal(err)
		}
	}
	if succeeded != 1 || rejected != 1 {
		t.Fatalf("got %d successful initializations and %d conflicts", succeeded, rejected)
	}
	for i, client := range []*Client{a, b} {
		token := []string{ta, tb}[i]
		login, err := client.keyLogin(token)
		check(t, err)
		pending := (KeyStorage{client.state}).path(client.base, login) + ".pending"
		if _, err := os.Stat(pending); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected staged candidate after a definitive result: %v", err)
		}
	}
}

func TestAccountKeyInitializationRecoversLostReply(t *testing.T) {
	database := teststore.New(t)
	ctx := t.Context()
	dir := t.TempDir()
	store, err := database.Open(dir)
	check(t, err)
	t.Cleanup(func() { store.Close() })
	check(t, service.NewAuth(store).Register(t.Context(), "alice", "test-password"))
	h := fileserver.New(store)
	a, token := initializationClient(t, store, h, "alice")
	forward := a.http.Transport
	attempt, cancel := context.WithCancel(ctx)
	defer cancel()
	a.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		resp, err := forward.RoundTrip(r)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("unexpected initialization status %d", resp.StatusCode)
		}
		cancel()
		return nil, io.ErrUnexpectedEOF
	})
	if err := a.InitAccountKey(attempt, token); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected lost reply: %v", err)
	}
	if err := a.AccountKeyStatus(token); !errors.Is(err, ErrAccountKeyMissing) {
		t.Fatalf("unconfirmed key was published: %v", err)
	}
	pending := (KeyStorage{a.state}).path(a.base, "alice") + ".pending"
	candidate, err := readPrivateKey(pending, fileapi.AccountKeyInitIDSize+fileapi.AccountKeySize)
	check(t, err)
	defer clear(candidate)
	check(t, store.Close())
	store, err = database.Open(dir)
	check(t, err)
	h = fileserver.New(store)

	b, otherToken := initializationClient(t, store, h, "alice")
	if err := b.InitAccountKey(ctx, otherToken); !errors.Is(err, ErrAccountKeyExists) {
		t.Fatalf("another client bypassed the recorded initialization: %v", err)
	}
	t.Setenv("MAI_STATE", a.state)
	restarted, err := New(a.base)
	check(t, err)
	restarted.http.Transport = keyInitTransport(h)
	newToken, err := restarted.Login(ctx, "alice", "test-password")
	check(t, err)
	check(t, restarted.InitAccountKey(ctx, newToken))
	key, err := restarted.accountKey(newToken)
	check(t, err)
	defer clear(key)
	if !bytes.Equal(key, candidate[fileapi.AccountKeyInitIDSize:]) {
		t.Fatal("retry replaced the original candidate")
	}
	if _, err := os.Stat(pending); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("staged candidate survived successful recovery: %v", err)
	}
}

func TestLegacyAccountCannotInitializeAnotherKey(t *testing.T) {
	store, err := teststore.New(t).Open(t.TempDir())
	check(t, err)
	defer store.Close()
	check(t, service.NewAuth(store).Register(t.Context(), "new-account", "test-password"))
	record, err := store.Account("new-account")
	check(t, err)
	check(t, store.SaveAccount("legacy", record[:len(record)-fileapi.AccountKeyInitIDSize]))
	h := fileserver.New(store)
	c := isolated(t)
	c.http.Transport = keyInitTransport(h)
	token, err := c.Login(t.Context(), "legacy", "test-password")
	check(t, err)
	var response *ResponseError
	if err := c.InitAccountKey(t.Context(), token); !errors.As(err, &response) || response.Status != http.StatusPreconditionFailed {
		t.Fatalf("legacy account could initialize a new key: %v", err)
	}
	if err := c.AccountKeyStatus(token); !errors.Is(err, ErrAccountKeyMissing) {
		t.Fatalf("legacy account has a new local key: %v", err)
	}
	if _, err := c.StartKeySync(t.Context(), token); err != nil {
		t.Fatalf("legacy account should still be able to request synchronization: %v", err)
	}
	t.Cleanup(func() { c.forget(token) })
}

func initializationClient(t *testing.T, store *filestore.Store, h http.Handler, login string) (*Client, string) {
	t.Helper()
	c := isolated(t)
	c.http.Transport = keyInitTransport(h)
	pair, err := store.Issue(login, "")
	check(t, err)
	c.saveSession(login, pair)
	return c, pair.Token
}

func keyInitTransport(h http.Handler) transport {
	return func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec.Result(), nil
	}
}
