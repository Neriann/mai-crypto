package filecli

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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
	t.Setenv("MAI_STATE", t.TempDir()+"/state")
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
		"register", "alice", "password12", "sync",
		"login", "alice", "password12", "sync",
		"upload", "the file", source, "magenta", "not-hex",
		"upload", "the file", source, "magenta", key, "sync",
		"list", "sync",
		"download", "the file", missing, "magenta", wrongKey, "sync",
		"download", "the file", destination, "magenta", key, "sync",
		"download", "the file", destination, "magenta", key, "sync",
		"delete", "the file", "sync", "list", "sync", "exit",
	}
	var output bytes.Buffer
	if err := Run(t.Context(), client, strings.NewReader(strings.Join(commands, "\n")), &output); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"Неизвестная команда", "Сначала выполните login", "register: готово", "login: готово",
		"Введите ключ", "upload: готово", "/files/alice/the file", "wrong key/algorithm",
		"download: готово", "file already exists", "delete: готово", "Файлов пока нет",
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
	t.Setenv("MAI_STATE", t.TempDir()+"/state")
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

// A stalled transfer must not block commands after wait. The notification only
// covers operations started before wait, even if later operations are still busy.
func TestConsoleWaitAllowsConcurrentCommands(t *testing.T) {
	uploadStarted, listed, deleteStarted := make(chan struct{}), make(chan struct{}), make(chan struct{})
	finishUpload, finishDelete := make(chan struct{}), make(chan struct{})
	var uploadOnce, deleteOnce sync.Once
	releaseUpload := func() { uploadOnce.Do(func() { close(finishUpload) }) }
	releaseDelete := func() { deleteOnce.Do(func() { close(finishDelete) }) }
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/login":
			w.Write([]byte(`{"token":"test-token"}`))
		case r.Method == http.MethodHead:
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodPut:
			close(uploadStarted)
			<-finishUpload
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodGet:
			close(listed)
			w.Write([]byte(`[]`))
		case r.Method == http.MethodDelete:
			close(deleteStarted)
			<-finishDelete
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	defer releaseUpload()
	defer releaseDelete()
	t.Setenv("MAI_STATE", t.TempDir()+"/state")
	client, err := fileclient.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(source, []byte("test"), 0600); err != nil {
		t.Fatal(err)
	}
	notified := make(chan struct{})
	out := writerFunc(func(data []byte) (int, error) {
		if bytes.Contains(data, []byte("Операции, запущенные до wait, завершены.")) {
			close(notified)
		}
		return len(data), nil
	})
	commands := []string{
		"login", "alice", "password12", "sync",
		"upload", "large", source, "magenta", "000102030405060708090a0b0c0d0e0f",
		"wait", "list", "delete", "other", "exit",
	}
	done := make(chan error, 1)
	go func() { done <- Run(t.Context(), client, strings.NewReader(strings.Join(commands, "\n")), out) }()
	await := func(ch <-chan struct{}, description string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out: %s", description)
		}
	}
	await(uploadStarted, "upload started")
	await(listed, "list while upload is blocked")
	await(deleteStarted, "delete while upload is blocked")
	select {
	case <-notified:
		t.Fatal("wait completed before upload")
	default:
	}
	releaseUpload()
	await(notified, "wait snapshot completed while later delete is blocked")
	releaseDelete()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("console did not exit")
	}
}

func TestConsoleLogoutCancelsRequestsAndAllowsLogin(t *testing.T) {
	started, canceled := make(chan struct{}, 4), make(chan struct{}, 4)
	revoked := make(chan struct{})
	var logins atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/login":
			if logins.Add(1) == 1 {
				w.Write([]byte(`{"token":"old"}`))
			} else {
				w.Write([]byte(`{"token":"new"}`))
			}
		case "/v1/logout":
			if r.Header.Get("Authorization") != "Bearer old" {
				t.Error("logout used wrong token")
			}
			close(revoked)
			w.WriteHeader(http.StatusNoContent)
		case "/v1/files":
			if r.Header.Get("Authorization") == "Bearer old" {
				started <- struct{}{}
				<-r.Context().Done()
				canceled <- struct{}{}
			} else {
				if r.Header.Get("Authorization") != "Bearer new" {
					t.Error("request used wrong token")
				}
				w.Write([]byte(`[]`))
			}
		default:
			t.Errorf("unexpected route: %s", r.URL.Path)
		}
	}))
	defer server.Close()
	t.Setenv("MAI_STATE", t.TempDir()+"/state")
	client, err := fileclient.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	in, input := io.Pipe()
	defer in.Close()
	defer input.Close()
	var output bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- Run(t.Context(), client, in, &output) }()
	send := func(commands string) {
		t.Helper()
		if _, err := io.WriteString(input, commands); err != nil {
			t.Fatal(err)
		}
	}
	await := func(ch <-chan struct{}) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(3 * time.Second):
			t.Fatal("logout did not cancel active requests")
		}
	}
	send("login\nalice\npassword12\nsync\nlist\nlist\nlist\nlist\n")
	for range 4 {
		await(started)
	}
	send("logout\ncancel\nlist\nsync\nlogin\nalice\npassword12\nsync\nlist\nsync\nexit\n")
	for range 4 {
		await(canceled)
	}
	await(revoked)
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("console did not exit")
	}
	for _, want := range []string{"logout: готово", "Сначала выполните login", "Файлов пока нет"} {
		if !strings.Contains(output.String(), want) {
			t.Errorf("missing %q: %s", want, output.String())
		}
	}
	if logins.Load() != 2 {
		t.Fatal("could not log in again")
	}
}

func TestConsoleLogoutDuringLogin(t *testing.T) {
	started, canceled := make(chan struct{}), make(chan struct{})
	var logins atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/login" && logins.Add(1) == 1 {
			io.Copy(io.Discard, r.Body)
			close(started)
			<-r.Context().Done()
			close(canceled)
			return
		}
		w.Write([]byte(`{"token":"new"}`))
	}))
	defer server.Close()
	t.Setenv("MAI_STATE", t.TempDir()+"/state")
	client, err := fileclient.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	in, input := io.Pipe()
	defer in.Close()
	defer input.Close()
	done := make(chan error, 1)
	go func() { done <- Run(t.Context(), client, in, io.Discard) }()
	io.WriteString(input, "login\nalice\npassword12\n")
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("login did not start")
	}
	io.WriteString(input, "logout\ncancel\nsync\nlogin\nalice\npassword12\nsync\nexit\n")
	select {
	case <-canceled:
	case <-time.After(3 * time.Second):
		t.Fatal("pending login was not canceled")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("console did not exit")
	}
	if logins.Load() != 2 {
		t.Fatal("could not log in after canceling login")
	}
}

func TestConsoleBackAtEveryPrompt(t *testing.T) {
	for _, command := range []struct {
		name          string
		values        []string
		authenticated bool
	}{
		{"register", []string{"alice", "password12"}, false},
		{"login", []string{"alice", "password12"}, false},
		{"upload", []string{"file", "local", "magenta", "000102030405060708090a0b0c0d0e0f"}, true},
		{"download", []string{"file", "local", "magenta", "000102030405060708090a0b0c0d0e0f"}, true},
		{"delete", []string{"file"}, true},
	} {
		for step := range command.values {
			t.Run(command.name+"/"+[]string{"first", "second", "third", "fourth"}[step], func(t *testing.T) {
				var requests atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					if r.URL.Path == "/v1/login" {
						w.Write([]byte(`{"token":"session"}`))
					} else if r.URL.Path == "/v1/files" && r.Method == http.MethodGet {
						w.Write([]byte(`[]`))
					} else {
						t.Errorf("canceled command made request: %s %s", r.Method, r.URL.Path)
					}
				}))
				defer server.Close()
				t.Setenv("MAI_STATE", t.TempDir()+"/state")
				client, err := fileclient.New(server.URL)
				if err != nil {
					t.Fatal(err)
				}
				var commands []string
				if command.authenticated {
					commands = append(commands, "login", "alice", "password12", "sync")
				}
				commands = append(commands, command.name)
				commands = append(commands, command.values[:step]...)
				commands = append(commands, " back ", "help")
				if command.authenticated {
					commands = append(commands, "list", "sync")
				}
				commands = append(commands, "exit")
				var output bytes.Buffer
				if err := Run(t.Context(), client, strings.NewReader(strings.Join(commands, "\n")), &output); err != nil {
					t.Fatal(err)
				}
				if strings.Count(output.String(), help) != 2 || !strings.Contains(output.String(), "Команда отменена.") {
					t.Fatalf("did not return to commands: %s", output.String())
				}
				var want int32
				if command.authenticated {
					want = 2 // Initial login and list after canceling the command.
					if !strings.Contains(output.String(), "list: готово") {
						t.Fatal("session lost after back")
					}
				}
				if requests.Load() != want {
					t.Fatalf("requests = %d, want %d", requests.Load(), want)
				}
			})
		}
	}
}

func TestLogoutUploadOrder(t *testing.T) {
	for _, offline := range []bool{false, true} {
		t.Run(fmt.Sprint(offline), func(t *testing.T) {
			t.Setenv("MAI_STATE", t.TempDir()+"/client")
			source := t.TempDir() + "/source"
			if err := os.WriteFile(source, []byte("file"), 0600); err != nil {
				t.Fatal(err)
			}
			started := make(chan string, 1)
			events := make(chan string, 5)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/v1/operations":
					io.WriteString(w, "[]")
				case r.URL.Path == "/v1/login":
					io.WriteString(w, `{"token":"access"}`)
				case r.Method == "HEAD":
					w.WriteHeader(404)
				case r.Method == "PUT":
					io.Copy(io.Discard, r.Body)
					started <- r.Header.Get("Operation-ID")
					<-r.Context().Done()
				case strings.HasSuffix(r.URL.Path, "/cancel"):
					events <- "cancel"
					if offline {
						w.WriteHeader(503)
						return
					}
					fmt.Fprintf(w, `{"operation_id":%q,"status":"cancelled"}`, strings.Split(r.URL.Path, "/")[3])
				case r.URL.Path == "/v1/logout":
					events <- "logout"
					w.WriteHeader(204)
				default:
					t.Errorf("unexpected %s", r.URL.Path)
				}
			}))
			defer srv.Close()
			client, err := fileclient.New(srv.URL)
			if err != nil {
				t.Fatal(err)
			}
			in, input := io.Pipe()
			defer input.Close()
			defer in.Close()
			var out bytes.Buffer
			done := make(chan error, 1)
			go func() { done <- Run(t.Context(), client, in, &out) }()
			fmt.Fprintf(input, "login\nu\npassword\nsync\nupload\nf\n%s\nmagenta\n000102030405060708090a0b0c0d0e0f\n", source)
			var id string
			select {
			case id = <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("upload not started")
			}
			io.WriteString(input, "logout\nback\nlogout\ncancel\nsync\nlogin\nu\npassword\nsync\noperations\nsync\nexit\n")
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("logout blocked")
			}
			if offline && (len(events) != 4 || <-events != "cancel" || <-events != "cancel") {
				t.Fatal("expected three cancellation attempts")
			}
			if len(events) != 2 || <-events != "cancel" || <-events != "logout" {
				t.Fatal("wrong cancellation order")
			}
			ids, err := client.Local("access")
			if err != nil {
				t.Fatal(err)
			}
			if offline {
				if !strings.Contains(out.String(), "результат отмены неизвестен") || len(ids) != 1 || ids[0] != id {
					t.Fatal(out.String(), ids)
				}
			} else if len(ids) != 0 || !strings.Contains(out.String(), id+": cancelled") {
				t.Fatal(out.String(), ids)
			}
		})
	}
}

func TestLogoutWait(t *testing.T) {
	t.Setenv("MAI_STATE", t.TempDir()+"/state")
	started, release := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/login":
			io.WriteString(w, `{"token":"session"}`)
		case "/v1/files":
			close(started)
			select {
			case <-r.Context().Done():
				t.Error("wait cancelled request")
			case <-release:
				io.WriteString(w, "[]")
			}
		case "/v1/logout":
			w.WriteHeader(204)
		}
	}))
	defer server.Close()
	client, err := fileclient.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	in, input := io.Pipe()
	defer in.Close()
	defer input.Close()
	var out bytes.Buffer
	done := make(chan error, 1)
	go func() { done <- Run(t.Context(), client, in, &out) }()
	io.WriteString(input, "login\nu\npassword\nsync\nlist\n")
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("request did not start")
	}
	io.WriteString(input, "logout\n")
	io.WriteString(input, "wait\n")
	close(release)
	io.WriteString(input, "sync\nexit\n")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "list: готово") || strings.Index(text, "list: готово") >= strings.Index(text, "logout: готово") {
		t.Fatal(text)
	}
}
