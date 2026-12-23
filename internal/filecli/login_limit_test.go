package filecli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"coursework/internal/fileapi"
	"coursework/internal/fileclient"
)

func TestLoginLimitInCLIAndTUI(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != fileapi.Login {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Retry-After", "37")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"message":"login limited"}`))
	}))
	t.Cleanup(server.Close)

	t.Setenv("MAI_STATE", t.TempDir()+"/client")
	client, err := fileclient.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	const message = "Слишком много попыток входа. Повторите попытку через 37 сек."
	var output bytes.Buffer
	if err := runText(t.Context(), client, strings.NewReader("login\nalice\npassword12\nsync\nexit\n"), &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), message) || requests.Load() != 1 {
		t.Fatalf("CLI made %d requests, output:\n%s", requests.Load(), &output)
	}

	u, screen := testTerminal(t, server.URL)
	typeText(u, "login\nalice\npassword12\n")
	nextResult(t, u)
	screen.SetSize(120, 25)
	u.draw(screen, time.Now())
	if u.token != "" || !strings.Contains(display(screen), message) || requests.Load() != 2 {
		t.Fatalf("expected a single TUI request, got %d total, screen:\n%s", requests.Load(), display(screen))
	}
}
