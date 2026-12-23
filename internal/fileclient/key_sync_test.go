package fileclient

import (
	"bytes"
	"context"
	"encoding/base64"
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
)

func TestAccountKeySyncAndFileTransfer(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	store, err := filestore.Open(dir)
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
	check(t, store.SaveAccount("alice", make([]byte, 48)))
	check(t, store.SaveAccount("bob", make([]byte, 48)))
	a, ta := connect(filepath.Join(t.TempDir(), "a"), "alice")
	b, tb := connect(filepath.Join(t.TempDir(), "b"), "alice")
	outsider, foreign := connect(filepath.Join(t.TempDir(), "foreign"), "bob")
	unbound, third := connect(filepath.Join(t.TempDir(), "third"), "alice")
	check(t, a.InitAccountKey(ta))
	key, err := a.accountKey(ta)
	check(t, err)
	defer clear(key)
	if err := a.InitAccountKey(ta); err == nil {
		t.Fatal("overwrote the existing key")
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
	assertNoKey := func(data []byte) {
		t.Helper()
		if bytes.Contains(data, key) || bytes.Contains(data, []byte(base64.StdEncoding.EncodeToString(key))) {
			t.Fatal("clear account key exposed")
		}
	}
	assertNoKey(observed.Bytes())
	for _, name := range []string{"state.db", "files/alice/macguffin", "files/alice/magenta"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		check(t, err)
		assertNoKey(data)
	}
}

func TestKeySyncMismatchAndCancellation(t *testing.T) {
	store, err := filestore.Open(t.TempDir())
	check(t, err)
	defer store.Close()
	check(t, store.SaveAccount("u", make([]byte, 48)))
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
	check(t, a.InitAccountKey(ta))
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
	done := make(chan error, 1)
	go func() {
		_, err := b.KeySyncStatus(pollCtx, tb, id)
		done <- err
	}()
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
