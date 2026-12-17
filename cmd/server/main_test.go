package main

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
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
			go func() { done <- waitForShutdown(server, served, signals, timeout) }()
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
