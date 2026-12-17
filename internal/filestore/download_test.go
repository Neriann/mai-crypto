package filestore

import (
	"errors"
	"strings"
	"testing"
)

func TestMigrationAndDownloadClaim(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, dir)
	must(t, s.SaveAccount("u", make([]byte, 48)))
	old, id, ticket, sum := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 64)
	must(t, s.RegisterUpload("u", old, "file"))
	_, e := s.db.Exec("DROP INDEX pending_expiry; ALTER TABLE operations DROP COLUMN created_at; ALTER TABLE operations DROP COLUMN updated_at; ALTER TABLE operations DROP COLUMN kind; ALTER TABLE operations DROP COLUMN source; ALTER TABLE operations DROP COLUMN claim; PRAGMA user_version=1")
	must(t, e)
	must(t, s.Close())
	s = openTest(t, dir)
	o, e := s.Operation("u", old, false)
	must(t, e)
	if o.Type != "upload" || o.Name != "file" || o.Status != "pending" {
		t.Fatal(o)
	}
	must(t, s.Save("u", "other", []byte("original")))
	must(t, s.RegisterDownload("u", id, "other"))
	if !errors.Is(s.RegisterUpload("u", id, "other"), ErrConflict) {
		t.Fatal("reused ID")
	}
	must(t, s.Delete("u", "other"))
	must(t, s.Save("u", "other", []byte("replaced")))
	if _, e = s.OpenDownload("u", id, "other"); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	_, e = s.PublishDownload("u", id, "prepare", ticket, sum)
	must(t, e)
	must(t, s.Close())
	s = openTest(t, dir)
	if _, e = s.Operation("u", id, true); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	if _, e = s.PublishDownload("u", id, "complete", old, sum); !errors.Is(e, ErrConflict) {
		t.Fatal(e)
	}
	_, e = s.PublishDownload("u", id, "complete", ticket, sum)
	must(t, e)
	o, e = s.Operation("u", id, true)
	must(t, e)
	if o.Status != "completed" || o.Type != "download" || o.Digest != sum {
		t.Fatal(o)
	}
}
