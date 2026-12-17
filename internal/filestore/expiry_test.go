package filestore

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func clockStore(t *testing.T) (*Store, func(time.Duration)) {
	s := openTest(t, t.TempDir())
	must(t, s.SaveAccount("u", make([]byte, 48)))
	now := time.Now()
	s.mu.Lock()
	s.now = func() time.Time { return now }
	s.mu.Unlock()
	return s, func(d time.Duration) { s.mu.Lock(); now = now.Add(d); s.mu.Unlock() }
}
func expectState(t *testing.T, s *Store, id, status string) {
	t.Helper()
	var got string
	must(t, s.db.QueryRow("SELECT status FROM operations WHERE id=?", id).Scan(&got))
	if got != status {
		t.Fatalf("%s got %s want %s", id, got, status)
	}
}
func TestPendingDeadline(t *testing.T) {
	s, advance := clockStore(t)
	a, b, c := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	must(t, s.RegisterUpload("u", a, "one"))
	must(t, s.Save("u", "file", []byte("data")))
	must(t, s.RegisterDownload("u", b, "file"))
	must(t, s.RegisterUpload("u", c, "two"))
	advance(24*time.Hour - time.Nanosecond)
	_, e := s.Operation("u", a, false)
	must(t, e)
	_, e = s.Operations("u")
	must(t, e)
	expectState(t, s, a, "pending")
	must(t, s.RegisterUpload("u", c, "two"))
	advance(time.Nanosecond)
	if _, e = s.Upload("u", a, "one", strings.Repeat("1", 64), bytes.NewReader(nil)); !errors.Is(e, ErrExpired) {
		t.Fatal(e)
	}
	expectState(t, s, a, "expired")
	if _, e = s.OpenDownload("u", b, "file"); !errors.Is(e, ErrExpired) {
		t.Fatal(e)
	}
	if !errors.Is(s.RegisterDownload("u", b, "file"), ErrExpired) || !errors.Is(s.RegisterUpload("u", a, "one"), ErrExpired) {
		t.Fatal("expired ID reused")
	}
	o, e := s.Operation("u", b, true)
	must(t, e)
	if o.Status != "expired" {
		t.Fatal(o)
	}
	must(t, s.expirePending())
	expectState(t, s, c, "pending")
	_, e = s.Operation("u", c, true)
	must(t, e)
	advance(365 * 24 * time.Hour)
	must(t, s.expirePending())
	expectState(t, s, c, "cancelled")
	expectState(t, s, b, "expired")
	expectState(t, s, a, "expired")
	data, e := s.OpenFile("u", "file")
	must(t, e)
	defer data.Close()
}
func TestExpiryDuringTransfers(t *testing.T) {
	s, advance := clockStore(t)
	a, b, c := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	sum := strings.Repeat("1", 64)
	must(t, s.Save("u", "file", []byte("data")))
	for _, id := range []string{b, c} {
		must(t, s.RegisterDownload("u", id, "file"))
	}
	_, e := s.PublishDownload("u", c, "prepare", a, sum)
	must(t, e)
	f, e := s.OpenDownload("u", b, "file")
	must(t, e)
	r, w := io.Pipe()
	defer w.Close()
	done := make(chan error, 1)
	go func() { _, e := s.Upload("u", a, "output", sum, r); r.Close(); done <- e }()
	_, e = w.Write([]byte("first"))
	must(t, e)
	advance(25 * time.Hour)
	must(t, s.expirePending())
	for _, id := range []string{a, b, c} {
		expectState(t, s, id, "pending")
	}
	must(t, w.CloseWithError(io.ErrUnexpectedEOF))
	if !errors.Is(<-done, io.ErrUnexpectedEOF) {
		t.Fatal("expected interruption")
	}
	must(t, f.Close())
	advance(23 * time.Hour)
	must(t, s.expirePending())
	for _, id := range []string{a, b, c} {
		expectState(t, s, id, "pending")
	}
	advance(time.Hour)
	must(t, s.expirePending())
	expectState(t, s, a, "expired")
	expectState(t, s, b, "expired")
	_, e = s.PublishDownload("u", c, "complete", a, sum)
	must(t, e)
	advance(1000 * time.Hour)
	must(t, s.expirePending())
	expectState(t, s, c, "completed")
}
func TestExpiryMigrationRestart(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	must(t, s.SaveAccount("u", make([]byte, 48)))
	id := strings.Repeat("a", 32)
	must(t, s.RegisterUpload("u", id, "file"))
	_, e := s.db.Exec("DROP INDEX pending_expiry; ALTER TABLE operations DROP COLUMN created_at; ALTER TABLE operations DROP COLUMN updated_at; PRAGMA user_version=2")
	must(t, e)
	must(t, s.Close())
	before := time.Now().UnixNano()
	s = openTest(t, dir)
	var created, updated int64
	must(t, s.db.QueryRow("SELECT created_at,updated_at FROM operations").Scan(&created, &updated))
	if created < before || updated != created {
		t.Fatal(created, updated)
	}
	expectState(t, s, id, "pending")
	_, e = s.db.Exec("UPDATE operations SET updated_at=?", time.Now().Add(-25*time.Hour).UnixNano())
	must(t, e)
	must(t, s.Close())
	s = openTest(t, dir)
	expectState(t, s, id, "expired")
}
