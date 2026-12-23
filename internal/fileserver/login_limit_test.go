package fileserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"coursework/internal/fileapi"
	"coursework/internal/filecrypt"
	"coursework/internal/filestore"
	"coursework/internal/server/service"
	"coursework/internal/teststore"
)

const wrongPassword = "incorrect-password"

type loginTestStore struct {
	*filestore.Store
	accountReads atomic.Int32
	readAccount  func(string) ([]byte, error)
}

func (s *loginTestStore) AccountContext(ctx context.Context, login string) ([]byte, error) {
	s.accountReads.Add(1)
	if s.readAccount != nil {
		return s.readAccount(login)
	}
	return s.Store.AccountContext(ctx, login)
}

func loginTestHandler(t *testing.T) (*loginTestStore, http.Handler) {
	t.Helper()
	store, err := teststore.New(t).Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	repository := &loginTestStore{Store: store}
	auth := service.NewAuth(repository)
	if err := auth.Register(t.Context(), "alice", password); err != nil {
		t.Fatal(err)
	}
	return repository, newHandler(store, auth)
}

func loginRequest(login, pass, remote string) *http.Request {
	body, err := json.Marshal(fileapi.Credentials{Login: login, Password: pass})
	if err != nil {
		panic(err)
	}
	r := httptest.NewRequest(http.MethodPost, fileapi.Login, bytes.NewReader(body))
	r.RemoteAddr = remote
	return r
}

func serveRequest(h http.Handler, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func requireStatus(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("got HTTP %d, want %d", w.Code, status)
	}
}

func TestLoginLimitSameForKnownAndUnknownAccounts(t *testing.T) {
	repository, handler := loginTestHandler(t)
	synctest.Test(t, func(t *testing.T) {
		var unauthorized, blocked string
		for _, user := range []string{"alice", "absent"} {
			for i := range 5 {
				r := loginRequest(user, wrongPassword, fmt.Sprintf("[2001:db8::%d]:4321", i+1))
				w := serveRequest(handler, r)
				requireStatus(t, w, http.StatusUnauthorized)
				if unauthorized != "" && unauthorized != w.Body.String() {
					t.Fatal("401 body differs between attempts")
				}
				unauthorized = w.Body.String()
			}
			w := serveRequest(handler, loginRequest(user, password, "192.0.2.1:9999"))
			requireStatus(t, w, http.StatusTooManyRequests)
			if w.Header().Get("Retry-After") != "60" || w.Header().Get("Content-Type") != "application/json" {
				t.Fatal(w.Header())
			}
			if blocked != "" && blocked != w.Body.String() {
				t.Fatal("429 body differs between known and unknown accounts")
			}
			blocked = w.Body.String()
		}
		// The account read precedes PBKDF2, including for unknown accounts.
		if n := repository.accountReads.Load(); n != 10 {
			t.Fatalf("account reads: %d, want 10", n)
		}
		time.Sleep(1500 * time.Millisecond)
		w := serveRequest(handler, loginRequest("alice", password, "192.0.2.1:9999"))
		requireStatus(t, w, http.StatusTooManyRequests)
		if w.Header().Get("Retry-After") != "59" {
			t.Fatal(w.Header())
		}
		time.Sleep(58500 * time.Millisecond)
		requireStatus(t, serveRequest(handler, loginRequest("alice", password, "192.0.2.1:9999")), http.StatusOK)
	})
}

func TestLoginIPLimitIgnoresForwardedHeadersAndPreservesSessions(t *testing.T) {
	repository, handler := loginTestHandler(t)
	w := serveRequest(handler, loginRequest("alice", password, "127.0.0.1:1234"))
	requireStatus(t, w, http.StatusOK)
	var pair fileapi.Session
	if err := json.Unmarshal(w.Body.Bytes(), &pair); err != nil || len(pair.Token) != 64 || len(pair.Refresh) != 64 {
		t.Fatal("invalid login session", err)
	}

	for i := range 25 {
		remote := fmt.Sprintf("127.0.0.1:%d", 10000+i)
		if i%2 == 0 {
			remote = fmt.Sprintf("[::ffff:127.0.0.1]:%d", 10000+i)
		}
		r := loginRequest("absent"+strconv.Itoa(i), wrongPassword, remote)
		spoof := fmt.Sprintf("192.0.2.%d", i+1)
		r.Header.Set("X-Forwarded-For", spoof)
		r.Header.Set("X-Real-IP", spoof)
		r.Header.Set("Forwarded", "for="+spoof)
		w := serveRequest(handler, r)
		if i < 19 {
			requireStatus(t, w, http.StatusUnauthorized)
		} else {
			requireStatus(t, w, http.StatusTooManyRequests)
			wait, err := strconv.Atoi(w.Header().Get("Retry-After"))
			if err != nil || wait <= 0 || wait > 60 {
				t.Fatalf("invalid Retry-After: %q", w.Header().Get("Retry-After"))
			}
		}
	}
	if n := repository.accountReads.Load(); n != 20 {
		t.Fatalf("account reads: %d, want 20", n)
	}

	request := func(method, path, token string, body []byte) *http.Request {
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("Authorization", "Bearer "+token)
		return r
	}
	const operationID = "0123456789abcdef0123456789abcdef"
	const file = fileapi.Files + "/demo"
	var wire bytes.Buffer
	if err := filecrypt.SealAccountStream("magenta", make([]byte, fileapi.AccountKeySize), strings.NewReader("still authorized"), &wire); err != nil {
		t.Fatal(err)
	}
	envelope := wire.Bytes()
	intent := []byte(`{"operation_id":"` + operationID + `","name":"demo","type":"upload"}`)
	r := request(http.MethodPost, fileapi.Operations, pair.Token, intent)
	requireStatus(t, serveRequest(handler, r), http.StatusNoContent)
	r = request(http.MethodPut, file, pair.Token, envelope)
	r.Header.Set("Operation-ID", operationID)
	r.Header.Set("Content-SHA256", fmt.Sprintf("%x", sha256.Sum256(envelope)))
	requireStatus(t, serveRequest(handler, r), http.StatusCreated)
	w = serveRequest(handler, request(http.MethodGet, file, pair.Token, nil))
	requireStatus(t, w, http.StatusOK)
	if !bytes.Equal(w.Body.Bytes(), envelope) {
		t.Fatal("downloaded envelope differs from uploaded envelope")
	}
	r = request(http.MethodGet, fileapi.KeyExchanges, pair.Token, nil)
	requireStatus(t, serveRequest(handler, r), http.StatusOK)

	r = request(http.MethodPost, fileapi.Refresh, pair.Refresh, nil)
	w = serveRequest(handler, r)
	requireStatus(t, w, http.StatusOK)
	var refreshed fileapi.Session
	if err := json.Unmarshal(w.Body.Bytes(), &refreshed); err != nil || len(refreshed.Token) != 64 || refreshed.Token == pair.Token {
		t.Fatal("invalid refreshed session", err)
	}
	r = request(http.MethodPost, fileapi.Logout, refreshed.Token, nil)
	requireStatus(t, serveRequest(handler, r), http.StatusNoContent)

}

func TestLoginReservationReleasedAfterErrorsAndCancellation(t *testing.T) {
	repository, handler := loginTestHandler(t)
	repository.readAccount = func(string) ([]byte, error) {
		return nil, errors.New("test repository error")
	}
	for i := range 6 {
		r := loginRequest("alice", password, fmt.Sprintf("192.0.2.%d:1234", i+1))
		requireStatus(t, serveRequest(handler, r), http.StatusInternalServerError)
	}

	entered, resume := make(chan struct{}, 6), make(chan struct{})
	repository.readAccount = func(login string) ([]byte, error) {
		entered <- struct{}{}
		<-resume
		return repository.Store.Account(login)
	}
	ctx, cancel := context.WithCancel(t.Context())
	func() {
		var wg sync.WaitGroup
		defer func() {
			cancel()
			close(resume)
			wg.Wait()
		}()
		request := func(remote string) <-chan *httptest.ResponseRecorder {
			result := make(chan *httptest.ResponseRecorder, 1)
			wg.Go(func() {
				r := loginRequest("alice", password, remote).WithContext(ctx)
				result <- serveRequest(handler, r)
			})
			return result
		}
		for i := range 5 {
			result := request(fmt.Sprintf("[2001:db8::%d]:1234", i+1))
			select {
			case <-entered:
			case w := <-result:
				t.Fatalf("attempt completed before the repository: %d", w.Code)
			}
		}
		result := request("192.0.2.8:1234")
		select {
		case <-entered:
			t.Fatal("sixth concurrent attempt reached the repository")
		case w := <-result:
			requireStatus(t, w, http.StatusTooManyRequests)
			if w.Header().Get("Retry-After") != "1" {
				t.Fatal(w.Header())
			}
		}
	}()

	repository.readAccount = nil
	for range 4 {
		requireStatus(t, serveRequest(handler, loginRequest("alice", wrongPassword, "192.0.2.8:1234")), http.StatusUnauthorized)
	}
	requireStatus(t, serveRequest(handler, loginRequest("alice", password, "192.0.2.8:1234")), http.StatusOK)
	for range 4 {
		requireStatus(t, serveRequest(handler, loginRequest("alice", wrongPassword, "192.0.2.8:1234")), http.StatusUnauthorized)
	}
	requireStatus(t, serveRequest(handler, loginRequest("alice", password, "192.0.2.8:1234")), http.StatusOK)
}

func TestLoginRejectionLogsAreSampled(t *testing.T) {
	_, handler := loginTestHandler(t)
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	for i := range 100 {
		w := serveRequest(handler, loginRequest("secret-login", wrongPassword, "[2001:db8::1]:4321"))
		switch {
		case i < 5:
			requireStatus(t, w, http.StatusUnauthorized)
		default:
			requireStatus(t, w, http.StatusTooManyRequests)
		}
	}
	for _, event := range []string{`"reason":"block_started"`, `"reason":"login_blocked"`, `"reason":"ip_limit"`} {
		if got := strings.Count(output.String(), event); got != 1 {
			t.Errorf("%s logged %d times", event, got)
		}
	}
	for _, secret := range []string{"secret-login", wrongPassword, "2001:db8::1"} {
		if strings.Contains(output.String(), secret) {
			t.Errorf("log leaked %q", secret)
		}
	}
	if got := strings.Count(strings.TrimSpace(output.String()), "\n") + 1; got != 8 {
		t.Errorf("logged %d lines, want 8", got)
	}
}
