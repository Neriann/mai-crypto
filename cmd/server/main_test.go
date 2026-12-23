package main

import (
	"context"
	"coursework/internal/fileapi"
	"coursework/internal/fileserver"
	"coursework/internal/teststore"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestShutdown(t *testing.T) {
	for _, mode := range []string{"finish", "timeout", "second signal"} {
		t.Run(mode, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			active, release, stopping := make(chan struct{}), make(chan struct{}), make(chan struct{})
			server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(active)
				select {
				case <-release:
					w.WriteHeader(http.StatusNoContent)
				case <-r.Context().Done():
				}
			})}
			defer server.Close()
			server.RegisterOnShutdown(func() { close(stopping) })
			served := make(chan error, 1)
			go func() { served <- server.Serve(ln) }()
			response := make(chan error, 1)
			go func() {
				resp, err := http.Get("http://" + ln.Addr().String())
				if err == nil {
					resp.Body.Close()
					if resp.StatusCode != http.StatusNoContent {
						err = errors.New(resp.Status)
					}
				}
				response <- err
			}()
			deadline := time.After(5 * time.Second)
			select {
			case <-active:
			case err := <-response:
				t.Fatalf("request ended early: %v", err)
			case <-deadline:
				t.Fatal("request did not start")
			}
			timeout := 30 * time.Second
			if mode == "timeout" {
				timeout = 100 * time.Millisecond
			}
			signals := make(chan os.Signal, 2)
			done := make(chan error, 1)
			go func() {
				done <- waitForShutdown(server, func(context.Context) error { return nil }, served, signals, timeout)
			}()
			signals <- syscall.SIGTERM
			select {
			case <-stopping:
			case <-deadline:
				t.Fatal("shutdown did not start")
			}
			switch mode {
			case "finish":
				close(release)
			case "second signal":
				signals <- os.Interrupt
			}
			select {
			case err := <-done:
				if (err == nil) != (mode == "finish") {
					t.Fatalf("shutdown returned %v", err)
				}
				if mode == "timeout" && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal(err)
				}
			case <-deadline:
				t.Fatal("shutdown stalled")
			}
			select {
			case err := <-response:
				if (err == nil) != (mode == "finish") {
					t.Fatalf("request returned %v", err)
				}
			case <-deadline:
				t.Fatal("request stalled")
			}
		})
	}
}

// During local encryption there is no open request between registration
// and the second HEAD. Both HEAD and PUT must work on fresh connections.
func TestShutdownBetweenUploadRequests(t *testing.T) {
	store, err := teststore.New(t).Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err = store.SaveAccount("u", make([]byte, 48)); err != nil {
		t.Fatal(err)
	}
	pair, err := store.Issue("u", "")
	if err != nil {
		t.Fatal(err)
	}
	id := strings.Repeat("a", 32)
	if err = store.RegisterUpload("u", id, "lesson.mp4"); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: fileserver.New(store)}
	defer server.Close()
	served := make(chan error, 1)
	go func() { served <- server.Serve(ln) }()
	signals := make(chan os.Signal, 2)
	done := make(chan error, 1)
	go func() { done <- waitForShutdown(server, store.Drain, served, signals, 5*time.Second) }()
	signals <- syscall.SIGTERM
	client := http.Client{Timeout: 2 * time.Second}
	request := func(method, path, body string) int {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+ln.Addr().String()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Close = true
		req.Header.Set("Authorization", "Bearer "+pair.Token)
		req.Header.Set("Operation-ID", id)
		req.Header.Set("Content-SHA256", fmt.Sprintf("%x", sha256.Sum256([]byte(body))))
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// A missing download source gives 404 before the registration gate closes.
	for {
		code := request("POST", fileapi.Operations, `{"type":"download","operation_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","name":"missing"}`)
		if code == 503 {
			break
		}
		if code != 404 {
			t.Fatal(code)
		}
		time.Sleep(time.Millisecond)
	}
	path := fileapi.Files + "/lesson.mp4"
	if code := request("HEAD", path, ""); code != 404 {
		t.Fatal(code)
	}
	if code := request("PUT", path, "sealed"); code != 201 {
		t.Fatal(code)
	}
	if err = <-done; err != nil {
		t.Fatal(err)
	}
	op, err := store.Operation("u", id, false)
	if err != nil || op.Status != fileapi.Completed {
		t.Fatal(op, err)
	}
}
