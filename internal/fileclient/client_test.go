package fileclient

import (
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"coursework/internal/fileapi"
	"coursework/internal/filestore"
)

func TestInvalidAddress(t *testing.T) {
	for _, address := range []string{"", "//localhost", "ftp://host", "http://", "http://user@host", "https://host/api", "http://host?", "http://host#fragment", "http://bad host"} {
		if _, err := New(address); err == nil {
			t.Errorf("invalid origin accepted: %q", address)
		}
	}
}

func TestClientServerErrors(t *testing.T) {
	t.Setenv("MAI_STATE", t.TempDir()+"/state")
	client, err := New("https://example.test/")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		status int
		body   string
		run    func() error
	}{
		{"malformed session", http.StatusOK, "{", func() error {
			_, err := client.Login(t.Context(), "alice", "password")
			return err
		}},
		{"empty token", http.StatusOK, "{}", func() error {
			_, err := client.Login(t.Context(), "alice", "password")
			return err
		}},
		{"malformed list", http.StatusOK, "[]{}", func() error {
			_, err := client.List(t.Context(), "token")
			return err
		}},
		{"plain error", http.StatusBadGateway, "upstream error", func() error {
			err := client.Delete(t.Context(), "token", "filename")
			var response *ResponseError
			if !errors.As(err, &response) || response.Status != http.StatusBadGateway || response.Message != "Bad Gateway" {
				t.Errorf("unexpected HTTP error: %v", err)
			}
			return err
		}},
		{"oversized reply", http.StatusOK, strings.Repeat("x", maxResponseBytes+1), func() error {
			_, err := client.List(t.Context(), "token")
			if !errors.Is(err, errResponseTooLarge) {
				t.Errorf("unexpected limit error: %v", err)
			}
			return err
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client.http.Transport = transport(func(request *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: tt.status,
					Status:     http.StatusText(tt.status),
					Body:       io.NopCloser(strings.NewReader(tt.body)),
					Request:    request,
				}, nil
			})
			if err := tt.run(); err == nil {
				t.Error("unexpected success")
			}
		})
	}
}

func TestLocalInputErrors(t *testing.T) {
	t.Setenv("MAI_STATE", t.TempDir()+"/state")
	client, err := New("http://example.test")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	seedTestAccount(t, client, "token")
	dir := t.TempDir()
	if err := client.UploadAccountFile(ctx, "token", "file", "magenta", dir+"/missing"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing source: %v", err)
	}
	if err := client.UploadAccountFile(ctx, "token", "file", "magenta", dir); err == nil {
		t.Error("directory accepted")
	}
	if err := client.DownloadAccountFile(ctx, "token", "a/b", dir+"/output"); !errors.Is(err, filestore.ErrName) {
		t.Errorf("unsafe download: %v", err)
	}
	if err := client.Delete(ctx, "token", "a/b"); !errors.Is(err, filestore.ErrName) {
		t.Errorf("unsafe delete: %v", err)
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func TestUploadChecksBeforeAndAfterEncryption(t *testing.T) {
	for _, existingInitially := range []bool{true, false} {
		t.Run(map[bool]string{true: "already exists", false: "appears during encryption"}[existingInitially], func(t *testing.T) {
			t.Setenv("MAI_STATE", t.TempDir()+"/state")
			client, err := New("http://example.test")
			if err != nil {
				t.Fatal(err)
			}
			checks := 0
			client.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
				if r.Method == "POST" && r.URL.Path == "/v1/operations" && checks == 1 {
					return response(204, ""), nil
				}
				if r.Method != http.MethodHead {
					t.Fatalf("unexpected transfer: %s", r.Method)
				}
				checks++
				status := http.StatusOK
				if !existingInitially && checks == 1 {
					status = http.StatusNotFound
				}
				return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
			})
			source := t.TempDir() + "/source"
			if err := os.WriteFile(source, []byte("content"), 0600); err != nil {
				t.Fatal(err)
			}
			algorithm := "magenta"
			if existingInitially {
				algorithm = "invalid"
			} // Conflict must precede cipher construction.
			seedTestAccount(t, client, "token")
			err = client.UploadAccountFile(t.Context(), "token", "file", algorithm, source)
			var response *ResponseError
			if !errors.As(err, &response) || response.Status != http.StatusConflict {
				t.Fatalf("want conflict, got %v", err)
			}
			want := 2
			if existingInitially {
				want = 1
			}
			if checks != want {
				t.Fatalf("checks = %d, want %d", checks, want)
			}
		})
	}
}

func TestDownloadChecksDestinationBeforeTransferAndDecryption(t *testing.T) {
	for _, existingInitially := range []bool{true, false} {
		t.Run(map[bool]string{true: "already exists", false: "appears during download"}[existingInitially], func(t *testing.T) {
			t.Setenv("MAI_STATE", t.TempDir()+"/state")
			client, err := New("http://example.test")
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			destination := dir + "/destination"
			create := func() {
				if err := os.WriteFile(destination, []byte("other task"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if existingInitially {
				create()
			}
			client.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
				if existingInitially {
					t.Fatal("started download despite existing destination")
				}
				if r.Method == "POST" {
					return response(204, ""), nil
				}
				create()
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("invalid ciphertext")), Request: r}, nil
			})
			// The destination conflict must be detected before attempting decryption.
			seedTestAccount(t, client, "token")
			err = client.DownloadAccountFile(t.Context(), "token", "file", destination)
			if !errors.Is(err, os.ErrExist) {
				t.Fatalf("want file exists, got %v", err)
			}
			data, err := os.ReadFile(destination)
			if err != nil || string(data) != "other task" {
				t.Fatalf("destination changed: %q, %v", data, err)
			}
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 {
				t.Fatalf("temporary output leaked: %v, %v", entries, err)
			}
		})
	}
}

func seedTestAccount(t *testing.T, c *Client, token string) {
	t.Helper()
	c.saveSession("u", fileapi.Session{Token: token})
	check(t, (KeyStorage{c.state}).save(c.base, "u", make([]byte, fileapi.AccountKeySize)))
}
