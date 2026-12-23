package fileserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"coursework/internal/fileapi"
	"coursework/internal/fileclient"
	"coursework/internal/filestore"
	"coursework/internal/server/service"
	"coursework/internal/teststore"
)

func setup(t *testing.T) (*fileclient.Client, *httptest.Server, *filestore.Store, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := teststore.New(t).Open(dir)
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

func uploadBytes(t *testing.T, client *fileclient.Client, token, name, algorithm string, data []byte) error {
	t.Helper()
	source := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	return client.UploadAccountFile(t.Context(), token, name, algorithm, source)
}

func downloadBytes(t *testing.T, client *fileclient.Client, token, name string) ([]byte, error) {
	t.Helper()
	destination := filepath.Join(t.TempDir(), "download")
	if err := client.DownloadAccountFile(t.Context(), token, name, destination); err != nil {
		return nil, err
	}
	return os.ReadFile(destination)
}

func TestAccountAndFileLifecycle(t *testing.T) {
	client, server, store, dir := setup(t)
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
	if err != nil || len(record) != service.PasswordSaltSize+sha256.Size+fileapi.AccountKeyInitIDSize || bytes.Contains(record, []byte(password)) {
		t.Fatalf("invalid account record: %x, %v", record, err)
	}
	other, err := store.Account("bob")
	if err != nil || bytes.Equal(record[:service.PasswordSaltSize], other[:service.PasswordSaltSize]) {
		t.Fatalf("accounts must have different salts: %v", err)
	}
	if second := login(t, client, "alice"); second == alice {
		t.Fatal("tokens reused")
	}
	files, err := client.List(ctx, alice)
	if err != nil || files == nil || len(files) != 0 {
		t.Fatalf("new account list: %v, %v", files, err)
	}

	for _, token := range []string{alice, bob} {
		if err := client.InitAccountKey(ctx, token); err != nil {
			t.Fatal(err)
		}
	}
	name := "Отчёт 16.bin"
	message := []byte("test\x00data\xff")
	for _, algorithm := range []string{"macguffin", "magenta"} {
		t.Run(algorithm, func(t *testing.T) {
			for _, method := range []string{http.MethodHead, http.MethodGet, http.MethodDelete} {
				req := httptest.NewRequest(method, "/v1/files/file", nil)
				resp := httptest.NewRecorder()
				server.Config.Handler.ServeHTTP(resp, req)
				if resp.Code != http.StatusUnauthorized {
					t.Fatalf("%s without token: HTTP %d", method, resp.Code)
				}
			}
			if err := uploadBytes(t, client, alice, name, algorithm, message); err != nil {
				t.Fatal(err)
			}
			status(t, uploadBytes(t, client, alice, name, algorithm, []byte("replacement")), http.StatusConflict)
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
			_, err = downloadBytes(t, client, bob, name)
			status(t, err, http.StatusNotFound)
			status(t, client.Delete(ctx, bob, name), http.StatusNotFound)
			got, err := downloadBytes(t, client, alice, name)
			if err != nil || !bytes.Equal(got, message) {
				t.Fatalf("download: %x, %v", got, err)
			}
			if err := client.Delete(ctx, alice, name); err != nil {
				t.Fatal(err)
			}
			_, err = downloadBytes(t, client, alice, name)
			status(t, err, http.StatusNotFound)
			status(t, client.Delete(ctx, alice, name), http.StatusNotFound)
		})
	}
	if err := uploadBytes(t, client, alice, "../bob", "magenta", nil); !errors.Is(err, filestore.ErrName) {
		t.Errorf("client path check: %v", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := client.List(ctx, alice); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled request: %v", err)
	}
}

func TestPersistenceAndHTTPValidation(t *testing.T) {
	client, server, store, dir := setup(t)
	token := register(t, client, "alice")
	if err := client.InitAccountKey(t.Context(), token); err != nil {
		t.Fatal(err)
	}
	if err := uploadBytes(t, client, token, "empty", "magenta", nil); err != nil {
		t.Fatal(err)
	}
	if data, err := downloadBytes(t, client, token, "empty"); err != nil || len(data) != 0 {
		t.Fatalf("empty file: %x, %v", data, err)
	}
	restarted := httptest.NewServer(New(store))
	defer restarted.Close()
	secondClient := connect(t, restarted)
	_, err := secondClient.List(t.Context(), token)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile(filepath.Join(dir, "files", "alice", "empty"))
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, restarted.URL+fileapi.Files+"/empty", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+login(t, secondClient, "alice"))
	resp, err := restarted.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK || !bytes.Equal(data, expected) {
		t.Fatalf("stored container after restart: HTTP %d, %v", resp.StatusCode, err)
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
	if err := client.InitAccountKey(ctx, token); err != nil {
		t.Fatal(err)
	}
	message := []byte("saved before logout")
	if err := uploadBytes(t, client, token, "saved", "magenta", message); err != nil {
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
		got, err := downloadBytes(t, client, valid, "saved")
		if err != nil || !bytes.Equal(got, message) {
			t.Fatalf("saved file after logout: %q, %v", got, err)
		}
	}
}

func TestFreshLoginAndRefresh(t *testing.T) {
	database := teststore.New(t)
	dir := t.TempDir()
	store, err := database.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	server := httptest.NewServer(New(store))
	defer server.Close()
	client := connect(t, server)
	if err = client.Register(t.Context(), "fresh", password); err != nil {
		t.Fatal(err)
	}
	token := login(t, client, "fresh")
	db := database.Connect(t)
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
	var revoked bool
	if err = db.QueryRow("SELECT revoked FROM sessions").Scan(&revoked); err != nil || !revoked {
		t.Fatal(revoked, err)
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
