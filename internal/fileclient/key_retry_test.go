package fileclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"coursework/internal/fileapi"
	"coursework/internal/fileserver"
	"coursework/internal/filestore"
	"coursework/internal/server/service"
	"coursework/internal/teststore"
)

func setupKeyRetry(t *testing.T) (*filestore.Store, http.Handler, *Client, string, *Client, string) {
	t.Helper()
	store, err := teststore.New(t).Open(t.TempDir())
	check(t, err)
	t.Cleanup(func() { store.Close() })
	check(t, service.NewAuth(store).Register(t.Context(), "alice", "test-password"))
	h := fileserver.New(store)
	a, ta := initializationClient(t, store, h, "alice")
	b, tb := initializationClient(t, store, h, "alice")
	t.Cleanup(func() { a.forget(ta); b.forget(tb) })
	check(t, a.InitAccountKey(t.Context(), ta))
	return store, h, a, ta, b, tb
}

// Lose the result at the command deadline, optionally after PostgreSQL committed.
func loseKeyRequest(t *testing.T, c *Client, route string, forward bool, call func(context.Context) error) []byte {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	original := c.http.Transport
	defer func() { c.http.Transport = original }()
	var sent []byte
	c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodPost || r.URL.Path != route {
			return original.RoundTrip(r)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return nil, err
		}
		sent = body
		if forward {
			r.Body = io.NopCloser(bytes.NewReader(sent))
			reply, err := original.RoundTrip(r)
			if err != nil {
				return nil, err
			}
			reply.Body.Close()
			if reply.StatusCode != http.StatusCreated && reply.StatusCode != http.StatusNoContent {
				return nil, errors.New("server rejected the request before the simulated loss")
			}
		}
		stop()
		return nil, io.ErrUnexpectedEOF
	})
	if err := call(ctx); !errors.Is(err, context.Canceled) || sent == nil {
		t.Fatalf("expected a lost response after sending %s: %v", route, err)
	}
	return sent
}

func recordKeyReplay(t *testing.T, c *Client, route string, expected []byte) {
	t.Helper()
	original := c.http.Transport
	c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPost && r.URL.Path == route {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, err
			}
			if !bytes.Equal(body, expected) {
				t.Error("retry changed the serialized message")
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
		return original.RoundTrip(r)
	})
	t.Cleanup(func() { c.http.Transport = original })
}

func TestKeySyncRecoversCreateAndAcceptAfterLostReplies(t *testing.T) {
	store, _, a, ta, b, tb := setupKeyRetry(t)
	ctx := t.Context()
	created := loseKeyRequest(t, b, fileapi.KeyExchanges, true, func(ctx context.Context) error {
		_, err := b.StartKeySync(ctx, tb)
		return err
	})
	list, err := b.KeyRequests(ctx, tb)
	check(t, err)
	if len(list) != 1 || list[0].Direction != fileapi.KeyOutgoing {
		t.Fatal("lost create was not listed as outgoing")
	}
	id := list[0].ID
	acceptRoute := fileapi.KeyExchanges + "/" + id + "/accept"
	accepted := loseKeyRequest(t, a, acceptRoute, true, func(ctx context.Context) error {
		_, err := a.AcceptKeySync(ctx, ta, id)
		return err
	})
	// Rotate between the two retries. The existing session still owns the request.
	_, err = store.Issue("", b.sessions[tb].pair.Refresh)
	check(t, err)
	recordKeyReplay(t, b, fileapi.KeyExchanges, created)
	recordKeyReplay(t, a, acceptRoute, accepted)
	started, err := b.StartKeySync(ctx, tb)
	check(t, err)
	if started.ID != id || started.State != fileapi.KeyAccepted {
		t.Fatalf("create replay returned %+v", started)
	}
	left, err := a.AcceptKeySync(ctx, ta, id)
	check(t, err)
	right, err := b.KeySyncStatus(ctx, tb, id)
	check(t, err)
	if len(left.Fingerprint) != 64 || left.Fingerprint != right.Fingerprint || b.access(tb) == tb {
		t.Fatal("idempotent replay or token rotation changed the exchange")
	}
	payloadRoute := fileapi.KeyExchanges + "/" + id + "/payload"
	sender := a.exchange(ta, id)
	sealed := loseKeyRequest(t, a, payloadRoute, true, func(ctx context.Context) error {
		_, err := a.ConfirmKeyMatch(ctx, ta, id, true)
		return err
	})
	sender.mu.Lock()
	destroyed := sender.party == nil
	sender.mu.Unlock()
	if !destroyed {
		t.Fatal("sender retained its DH private key after sealing")
	}
	recordKeyReplay(t, a, payloadRoute, sealed)
	sent, err := a.ConfirmKeyMatch(ctx, ta, id, true)
	check(t, err)
	if sent.State != fileapi.KeyTransferred {
		t.Fatal("sending the key should report transferred")
	}
	remote, err := a.KeySyncStatus(ctx, ta, id)
	check(t, err)
	if remote.State != fileapi.KeyTransferred {
		t.Fatal("exchange completed before the receiver saved the key")
	}
	_, err = b.ConfirmKeyMatch(ctx, tb, id, true)
	check(t, err)
	remote, err = a.KeySyncStatus(ctx, ta, id)
	check(t, err)
	if remote.State != fileapi.KeyCompleted {
		t.Fatal("receiver confirmation did not complete exchange")
	}
}

func TestKeySyncRetriesCompleteWithoutDownloadingKeyAgain(t *testing.T) {
	for _, delivered := range []bool{false, true} {
		name := "lost request"
		if delivered {
			name = "lost reply"
		}
		t.Run(name, func(t *testing.T) {
			store, h, a, ta, b, tb := setupKeyRetry(t)
			ctx := t.Context()
			started, err := b.StartKeySync(ctx, tb)
			check(t, err)
			id := started.ID
			_, err = a.AcceptKeySync(ctx, ta, id)
			check(t, err)
			_, err = b.KeySyncStatus(ctx, tb, id)
			check(t, err)
			_, err = a.ConfirmKeyMatch(ctx, ta, id, true)
			check(t, err)
			route := fileapi.KeyExchanges + "/" + id + "/complete"
			loseKeyRequest(t, b, route, delivered, func(ctx context.Context) error {
				_, err := b.ConfirmKeyMatch(ctx, tb, id, true)
				if err == nil || !strings.Contains(err.Error(), "Ключ сохранён локально. Завершение обмена на сервере не подтверждено") {
					t.Fatalf("missing local-save result: %v", err)
				}
				return err
			})
			check(t, b.AccountKeyStatus(tb))
			state, err := a.KeySyncStatus(ctx, ta, id)
			check(t, err)
			if delivered && state.State != fileapi.KeyCompleted || !delivered && state.State != fileapi.KeyTransferred {
				t.Fatalf("unexpected state before replay: %s", state.State)
			}
			source := filepath.Join(t.TempDir(), "sample")
			check(t, os.WriteFile(source, []byte("account key survives a lost acknowledgement"), 0600))
			check(t, a.UploadAccountFile(ctx, ta, "sample", "magenta", source))
			// A new process with this state can download even before any complete retry.
			restarted, err := NewWithState(b.base, b.state)
			check(t, err)
			restarted.http.Transport = keyInitTransport(h)
			pair, err := store.Issue("alice", "")
			check(t, err)
			restarted.saveSession("alice", pair)
			dest := source + ".received"
			check(t, restarted.DownloadAccountFile(ctx, pair.Token, "sample", dest))
			got, err := os.ReadFile(dest)
			check(t, err)
			want, err := os.ReadFile(source)
			check(t, err)
			if !bytes.Equal(want, got) {
				t.Fatal("download after restart changed file contents")
			}
			original := b.http.Transport
			b.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
				if r.Method != http.MethodPost || r.URL.Path != route {
					return nil, errors.New("completion replay tried to fetch the key again")
				}
				return original.RoundTrip(r)
			})
			_, err = b.ConfirmKeyMatch(ctx, tb, id, true)
			check(t, err)
		})
	}
}

func TestKeySyncCancelsAnExchangeAfterRestart(t *testing.T) {
	store, h, a, ta, b, tb := setupKeyRetry(t)
	ctx := t.Context()
	started, err := b.StartKeySync(ctx, tb)
	check(t, err)
	_, err = a.AcceptKeySync(ctx, ta, started.ID)
	check(t, err)
	// New sessions do not have the old local DH state or access to the payload.
	restarted, err := NewWithState(a.base, a.state)
	check(t, err)
	restarted.http.Transport = keyInitTransport(h)
	pair, err := store.Issue("alice", "")
	check(t, err)
	token := pair.Token
	restarted.saveSession("alice", pair)
	check(t, restarted.AccountKeyStatus(token))
	list, err := restarted.KeyRequests(ctx, token)
	check(t, err)
	if len(list) != 1 || list[0].ID != started.ID || list[0].Direction != fileapi.KeyOtherSession {
		t.Fatal("previous exchange unavailable for cleanup")
	}
	if _, err := restarted.KeySyncStatus(ctx, token, started.ID); err == nil {
		t.Fatal("new session could read another session's exchange messages")
	}
	if _, err := restarted.AcceptKeySync(ctx, token, started.ID); err == nil || restarted.exchange(token, started.ID) != nil {
		t.Fatal("new session generated a new DH pair for an accepted exchange")
	}
	check(t, restarted.CancelKeySync(ctx, token, started.ID))
	state, err := a.KeySyncStatus(ctx, ta, started.ID)
	check(t, err)
	if state.State != fileapi.KeyCancelled {
		t.Fatal(state)
	}
	receiver, receiverToken := initializationClient(t, store, h, "alice")
	t.Cleanup(func() { receiver.forget(receiverToken) })
	fresh, err := receiver.StartKeySync(ctx, receiverToken)
	check(t, err)
	if fresh.ID == started.ID || fresh.State != fileapi.KeyPending {
		t.Fatal(fresh)
	}
}

func TestKeySyncRejectsSubstitutionOfOwnPublicValue(t *testing.T) {
	_, h, a, ta, b, tb := setupKeyRetry(t)
	ctx := t.Context()
	started, err := b.StartKeySync(ctx, tb)
	check(t, err)
	_, err = a.AcceptKeySync(ctx, ta, started.ID)
	check(t, err)
	b.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if r.Method == http.MethodGet && r.URL.Path == fileapi.KeyExchanges+"/"+started.ID {
			var wire fileapi.KeyExchange
			if err := json.Unmarshal(rec.Body.Bytes(), &wire); err != nil {
				return nil, err
			}
			wire.ReceiverPublic = wire.SenderPublic
			rec = httptest.NewRecorder()
			json.NewEncoder(rec).Encode(wire)
		}
		return rec.Result(), nil
	})
	if _, err := b.KeySyncStatus(ctx, tb, started.ID); err == nil || !strings.Contains(err.Error(), "подменён собственный") {
		t.Fatalf("substituted public key was accepted: %v", err)
	}
	state, err := a.KeySyncStatus(ctx, ta, started.ID)
	check(t, err)
	if state.State != fileapi.KeyCancelled {
		t.Fatal(state)
	}
}

func TestCancelAfterLostCreateAllowsImmediateNewRequest(t *testing.T) {
	_, _, _, _, b, tb := setupKeyRetry(t)
	ctx := t.Context()
	loseKeyRequest(t, b, fileapi.KeyExchanges, true, func(ctx context.Context) error {
		_, err := b.StartKeySync(ctx, tb)
		return err
	})
	list, err := b.KeyRequests(ctx, tb)
	check(t, err)
	if len(list) != 1 {
		t.Fatal(list)
	}
	check(t, b.CancelKeySync(ctx, tb, list[0].ID))
	fresh, err := b.StartKeySync(ctx, tb)
	check(t, err)
	if fresh.ID == list[0].ID || fresh.State != fileapi.KeyPending {
		t.Fatal(fresh)
	}
}

func TestStateDirectoryPriorityAndKeyPersistence(t *testing.T) {
	root := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(root, "config"))
	t.Setenv("MAI_STATE", filepath.Join(root, "environment"))
	origin := "http://localhost:8080"
	aDir, bDir := filepath.Join(root, "client-a"), filepath.Join(root, "client-b")
	a, err := NewWithState(origin, aDir)
	check(t, err)
	b, err := NewWithState(origin, bDir)
	check(t, err)
	key := bytes.Repeat([]byte{7}, fileapi.AccountKeySize)
	check(t, (KeyStorage{a.state}).save(a.base, "alice", key))
	if _, err := (KeyStorage{b.state}).load(b.base, "alice"); !errors.Is(err, ErrAccountKeyMissing) {
		t.Fatalf("second client shared the first client's key: %v", err)
	}
	restarted, err := NewWithState(origin, aDir)
	check(t, err)
	got, err := (KeyStorage{restarted.state}).load(restarted.base, "alice")
	check(t, err)
	if !bytes.Equal(key, got) || a.state != aDir || b.state != bDir {
		t.Fatal("explicit state paths were ignored or key did not persist")
	}
	env, err := New(origin)
	check(t, err)
	if env.state != filepath.Join(root, "environment") {
		t.Fatal("MAI_STATE was ignored")
	}
	t.Setenv("MAI_STATE", "")
	def, err := New(origin)
	check(t, err)
	if def.state != filepath.Join(root, "config", "mai-files") {
		t.Fatal("default state directory changed")
	}
}

func TestLocalKeyExchangeExpiresAndClearsDHParty(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := isolated(t)
		c.saveSession("u", fileapi.Session{Token: "active"})
		x, err := c.prepareExchange("active", "", false, time.Time{})
		check(t, err)
		time.Sleep(fileapi.KeyExchangeTTL * time.Second)
		synctest.Wait()
		if x.ctx.Err() == nil || x.party != nil || c.exchange("active", "") != nil {
			t.Fatal("expired exchange retained its local DH party")
		}
	})
}
