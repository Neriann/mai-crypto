package filestore

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDrainOnlyCurrentTransfers(t *testing.T) {
	cfg := newTestDatabase(t)
	dir := t.TempDir()
	s := openTest(t, dir, cfg)
	must(t, s.SaveAccount("u", make([]byte, 48)))
	old, upload, download, newID := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	must(t, s.RegisterUpload("u", old, "old"))
	must(t, s.Close())
	s = openTest(t, dir, cfg)
	must(t, s.RegisterUpload("u", old, "old"))
	must(t, s.Save("u", "source", []byte("file")))
	must(t, s.RegisterDownload("u", download, "source"))
	must(t, s.RegisterUpload("u", upload, "target"))
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.Drain(ctx) }()
	for {
		s.mu.Lock()
		draining := s.draining
		s.mu.Unlock()
		if draining {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("drain returned early: %v", err)
		case <-time.After(time.Millisecond):
		}
	}
	must(t, s.RegisterUpload("u", upload, "target"))
	must(t, s.RegisterDownload("u", download, "source"))
	_, err := s.Upload("u", newID, "other", strings.Repeat("a", 64), strings.NewReader("body"))
	for _, e := range []error{err, s.RegisterUpload("u", newID, "other"), s.RegisterDownload("u", newID, "source")} {
		if !errors.Is(e, ErrDraining) {
			t.Fatalf("new transfer: %v", e)
		}
	}
	_, err = s.Operation("u", upload, true)
	must(t, err)
	select {
	case err := <-done:
		t.Fatalf("download still pending: %v", err)
	case <-time.After(150 * time.Millisecond):
	}
	_, err = s.Operation("u", download, true)
	must(t, err)
	must(t, <-done)
	o, err := s.Operation("u", old, false)
	must(t, err)
	if o.Status != "pending" {
		t.Fatal(o)
	}
}
