package fileclient

import (
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"

	"coursework/internal/filecrypt"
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
		{"oversized reply", http.StatusOK, strings.Repeat("x", filecrypt.MaxEnvelope+1), func() error {
			_, err := client.Download(t.Context(), "token", "filename", "magenta", make([]byte, 16))
			if !errors.Is(err, filecrypt.ErrTooLarge) {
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
	client, err := New("http://example.test")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	dir := t.TempDir()
	if err := client.UploadFile(ctx, "token", "file", "magenta", nil, dir+"/missing"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing source: %v", err)
	}
	if err := client.UploadFile(ctx, "token", "file", "magenta", nil, dir); err == nil {
		t.Error("directory accepted")
	}
	if _, err := client.Download(ctx, "token", "a/b", "magenta", nil); !errors.Is(err, filestore.ErrName) {
		t.Errorf("unsafe download: %v", err)
	}
	if err := client.Delete(ctx, "token", "a/b"); !errors.Is(err, filestore.ErrName) {
		t.Errorf("unsafe delete: %v", err)
	}
}

type transport func(*http.Request) (*http.Response, error)

func (f transport) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }
