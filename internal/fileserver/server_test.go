package fileserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"

	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"coursework/internal/fileclient"
	"coursework/internal/filecrypt"
	"coursework/internal/filestore"
)

func setup(t *testing.T) (*fileclient.Client, *httptest.Server, *filestore.Store, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := filestore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	server := httptest.NewServer(New(store))
	t.Cleanup(server.Close)
	return connect(t, server), server, store, dir
}

func connect(t *testing.T, server *httptest.Server) *fileclient.Client {
	t.Helper()
	t.Setenv("MAI_STATE", t.TempDir()+"/state")
	client, err := fileclient.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func status(t *testing.T, err error, want int) {
	t.Helper()
	var response *fileclient.ResponseError
	if !errors.As(err, &response) || response.Status != want {
		t.Fatalf("error %v, want HTTP %d", err, want)
	}
}

const password = "курс-2026"

func login(t *testing.T, client *fileclient.Client, user string) string {
	t.Helper()
	token, err := client.Login(t.Context(), user, password)
	if err != nil || len(token) != 64 {
		t.Fatalf("login: token length %d, error %v", len(token), err)
	}
	return token
}

func register(t *testing.T, client *fileclient.Client, user string) string {
	t.Helper()
	if err := client.Register(t.Context(), user, password); err != nil {
		t.Fatal(err)
	}
	return login(t, client, user)
}

func TestAccountAndFileLifecycle(t *testing.T) {
	client, _, store, dir := setup(t)
	ctx := t.Context()
	alice := register(t, client, "alice")
	bob := register(t, client, "bob")

	status(t, client.Register(ctx, "alice", password), http.StatusConflict)
	status(t, client.Register(ctx, "../bad", password), http.StatusBadRequest)
	status(t, client.Register(ctx, "short", "123"), http.StatusBadRequest)
	_, err := client.Login(ctx, "alice", "wrong-pass")
	status(t, err, http.StatusUnauthorized)
	_, err = client.Login(ctx, "unknown", password)
	status(t, err, http.StatusUnauthorized)
	_, err = client.List(ctx, "")
	status(t, err, http.StatusUnauthorized)
	_, err = client.List(ctx, strings.Repeat("g", 64))
	status(t, err, http.StatusUnauthorized)
	_, err = client.List(ctx, strings.Repeat("0", 64))
	status(t, err, http.StatusUnauthorized)

	record, err := store.Account("alice")
	if err != nil || len(record) != saltSize+sha256.Size || bytes.Contains(record, []byte(password)) {
		t.Fatalf("invalid account record: %x, %v", record, err)
	}
	other, err := store.Account("bob")
	if err != nil || bytes.Equal(record[:saltSize], other[:saltSize]) {
		t.Fatalf("accounts must have different salts: %v", err)
	}
	if second := login(t, client, "alice"); second == alice {
		t.Fatal("tokens reused")
	}
	files, err := client.List(ctx, alice)
	if err != nil || files == nil || len(files) != 0 {
		t.Fatalf("new account list: %v, %v", files, err)
	}

	name := "Отчёт 16.bin"
	key := make([]byte, 16)
	message := []byte("test\x00data\xff")
	for _, algorithm := range []string{"macguffin", "magenta"} {
		t.Run(algorithm, func(t *testing.T) {
			status(t, client.Upload(ctx, "", name, algorithm, key, message), http.StatusUnauthorized)
			_, err := client.Download(ctx, "", name, algorithm, key)
			status(t, err, http.StatusUnauthorized)
			status(t, client.Delete(ctx, "", name), http.StatusUnauthorized)
			if err := client.Upload(ctx, alice, name, algorithm, key, message); err != nil {
				t.Fatal(err)
			}
			status(t, client.Upload(ctx, alice, name, algorithm, key, []byte("replacement")), http.StatusConflict)
			raw, err := os.ReadFile(filepath.Join(dir, "files", "alice", name))
			if err != nil || bytes.Contains(raw, message) {
				t.Fatalf("server file: %q, %v", raw, err)
			}
			files, err := client.List(ctx, alice)
			if err != nil || len(files) != 1 || files[0].Path != "/files/alice/"+name || files[0].Size != int64(len(raw)) {
				t.Fatalf("bad listing: %v %v", files, err)
			}
			files, err = client.List(ctx, bob)
			if err != nil || len(files) != 0 {
				t.Fatalf("bob listing: %v %v", files, err)
			}
			_, err = client.Download(ctx, bob, name, algorithm, key)
			status(t, err, http.StatusNotFound)
			status(t, client.Delete(ctx, bob, name), http.StatusNotFound)
			_, err = client.Download(ctx, alice, name, algorithm, bytes.Repeat([]byte{8}, 16))
			if !errors.Is(err, filecrypt.ErrEnvelope) {
				t.Errorf("wrong key: %v", err)
			}
			got, err := client.Download(ctx, alice, name, algorithm, key)
			if err != nil || !bytes.Equal(got, message) {
				t.Fatalf("download: %x, %v", got, err)
			}
			if err := client.Delete(ctx, alice, name); err != nil {
				t.Fatal(err)
			}
			_, err = client.Download(ctx, alice, name, algorithm, key)
			status(t, err, http.StatusNotFound)
			status(t, client.Delete(ctx, alice, name), http.StatusNotFound)
		})
	}
	if err := client.Upload(ctx, alice, "../bob", "magenta", key, nil); !errors.Is(err, filestore.ErrName) {
		t.Errorf("client path check: %v", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := client.List(ctx, alice); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled request: %v", err)
	}
}

func TestPersistenceAndHTTPValidation(t *testing.T) {
	client, server, store, _ := setup(t)
	token := register(t, client, "alice")
	key := make([]byte, 16)
	if err := client.Upload(t.Context(), token, "empty", "magenta", key, nil); err != nil {
		t.Fatal(err)
	}
	restarted := httptest.NewServer(New(store))
	defer restarted.Close()
	secondClient := connect(t, restarted)
	_, err := secondClient.List(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	data, err := secondClient.Download(t.Context(), login(t, secondClient, "alice"), "empty", "magenta", key)
	if err != nil || len(data) != 0 {
		t.Fatalf("empty file after restart: %x, %v", data, err)
	}

	for _, tt := range []struct {
		method, route, body string
		status              int
	}{
		{"GET", "/v1/register", "", 405},
		{"POST", "/v1/register", "{", 400},
		{"POST", "/v1/login", `{"login":"alice","password":"password"}{}`, 400},
		{"POST", "/v1/login", `{"login":"alice","password":"password","extra":0}`, 400},
		{"POST", "/v1/login", strings.Repeat(" ", 4097), 400},
		{"PUT", "/v1/files/%2e%2e%2faccounts", "payload", 400},
		{"GET", "/v1/files/%2fetc", "", 400},
		{"DELETE", "/v1/files/%2e%2e%5caccounts", "", 400},
		{"PUT", "/v1/files/blank", "", 400},
	} {
		t.Run(tt.method+tt.route, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), tt.method, server.URL+tt.route, strings.NewReader(tt.body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tt.status {
				t.Fatalf("status = %d; want %d", resp.StatusCode, tt.status)
			}
		})
	}
}

func TestLogoutRevokesOnlyCurrentSession(t *testing.T) {
	client, _, _, _ := setup(t)
	ctx := t.Context()
	token := register(t, client, "alice")
	other := login(t, client, "alice")
	key := make([]byte, 16)
	message := []byte("saved before logout")
	if err := client.Upload(ctx, token, "saved", "magenta", key, message); err != nil {
		t.Fatal(err)
	}
	if err := client.Logout(ctx, token); err != nil {
		t.Fatal(err)
	}
	_, err := client.List(ctx, token)
	status(t, err, http.StatusUnauthorized)
	status(t, client.Logout(ctx, token), http.StatusUnauthorized)
	for _, invalid := range []string{"", "bad", strings.Repeat("0", 64)} {
		status(t, client.Logout(ctx, invalid), http.StatusUnauthorized)
	}
	for _, valid := range []string{other, login(t, client, "alice")} {
		got, err := client.Download(ctx, valid, "saved", "magenta", key)
		if err != nil || !bytes.Equal(got, message) {
			t.Fatalf("saved file after logout: %q, %v", got, err)
		}
	}
}

func TestMigratedLoginAndRefresh(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(dir+"/accounts", 0700); err != nil {
		t.Fatal(err)
	}
	salt := bytes.Repeat([]byte{1}, 16)
	record := append(salt, passwordHash(password, salt)...)
	if err := os.WriteFile(dir+"/accounts/legacy", record, 0600); err != nil {
		t.Fatal(err)
	}
	store, err := filestore.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	server := httptest.NewServer(New(store))
	defer server.Close()
	client := connect(t, server)
	token := login(t, client, "legacy")
	db, err := sql.Open("sqlite3", dir+"/state.db")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("UPDATE sessions SET expires=0"); err != nil {
		t.Fatal(err)
	}
	if _, err = client.List(t.Context(), token); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = db.QueryRow("SELECT count(*) FROM refresh_tokens").Scan(&count); err != nil || count != 2 {
		t.Fatal(count, err)
	}
	if err = client.Logout(t.Context(), token); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRow("SELECT revoked FROM sessions").Scan(&count); err != nil || count != 1 {
		t.Fatal(count, err)
	}
}

func TestDownloadLength(t *testing.T) {
	_, _, s, _ := setup(t)
	if err := s.SaveAccount("u", make([]byte, 48)); err != nil {
		t.Fatal(err)
	}
	pair, err := s.Issue("u", "")
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte{7}, 65537)
	if err = s.Save("u", "example", data); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/v1/files/example", nil)
	req.Header.Set("Authorization", "Bearer "+pair.Token)
	rec := httptest.NewRecorder()
	New(s).ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Result().ContentLength != int64(len(data)) || !bytes.Equal(rec.Body.Bytes(), data) {
		t.Fatal(rec.Code, rec.Header())
	}
}
