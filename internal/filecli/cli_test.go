package filecli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"coursework/internal/fileclient"
	"coursework/internal/fileserver"
	"coursework/internal/filestore"
)

func TestConsole(t *testing.T) {
	dir := t.TempDir()
	store, err := filestore.Open(filepath.Join(dir, "storage"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	server := httptest.NewServer(fileserver.New(store))
	defer server.Close()
	client, err := fileclient.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	source, destination := filepath.Join(dir, "input file"), filepath.Join(dir, "output file")
	missing := filepath.Join(dir, "wrong key")
	message := []byte{0, 0xff, 0x42}
	if err := os.WriteFile(source, message, 0600); err != nil {
		t.Fatal(err)
	}
	key := "000102030405060708090a0b0c0d0e0f"
	wrongKey := "ff0102030405060708090a0b0c0d0e0f"
	commands := []string{
		"bad-command", "list", "help",
		"register", "alice", "password12", "wait",
		"login", "alice", "password12", "wait",
		"upload", "the file", source, "magenta", "not-hex",
		"upload", "the file", source, "magenta", key, "wait",
		"list", "wait",
		"download", "the file", missing, "magenta", wrongKey, "wait",
		"download", "the file", destination, "magenta", key, "wait",
		"download", "the file", destination, "magenta", key, "wait",
		"delete", "the file", "wait", "list", "wait", "exit",
	}
	var output bytes.Buffer
	if err := Run(t.Context(), client, strings.NewReader(strings.Join(commands, "\n")), &output); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"Неизвестная команда", "Сначала выполните login", "register: готово", "login: готово",
		"Введите ключ", "upload: готово", "/files/alice/the file", "wrong key/algorithm",
		"download: готово", "file exists", "delete: готово", "Файлов пока нет",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Errorf("missing %q in output:\n%s", expected, &output)
		}
	}
	got, err := os.ReadFile(destination)
	if err != nil || !bytes.Equal(got, message) {
		t.Errorf("output file = %x, %v", got, err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("wrong key produced a file: %v", err)
	}
}

func TestConsoleProcessesInputDuringRequest(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-finish
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()
	defer close(finish)
	client, err := fileclient.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	advanced := make(chan struct{})
	out := writerFunc(func(data []byte) (int, error) {
		if bytes.Contains(data, []byte("Неизвестная команда")) {
			close(advanced)
		}
		return len(data), nil
	})
	go Run(t.Context(), client, strings.NewReader("register\nalice\npassword12\nunknown\nexit\n"), out)
	for _, signal := range []chan struct{}{started, advanced} {
		select {
		case <-signal:
		case <-time.After(3 * time.Second):
			t.Fatal("the console blocked during a request")
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(data []byte) (int, error) { return f(data) }
