package fileclient

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"coursework/internal/fileapi"
	"coursework/internal/fileserver"
	"coursework/internal/filestore"
)

func TestExpiredClientRecords(t *testing.T) {
	c := isolated(t)
	dir := t.TempDir()
	s, e := filestore.Open(dir)
	check(t, e)
	defer s.Close()
	db, e := sql.Open("sqlite3", dir+"/state.db")
	check(t, e)
	defer db.Close()
	check(t, s.SaveAccount("u", make([]byte, 48)))
	check(t, s.Save("u", "source", []byte("original")))
	pair, e := s.Issue("u", "")
	check(t, e)
	token := pair.Token
	c.saveSession("u", pair)
	h := fileserver.New(s)
	c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if strings.HasPrefix(r.URL.Path, "/v1/files/") {
			t.Fatal("expired transfer attempted")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Result(), nil
	})
	check(t, os.MkdirAll(c.folder(token), 0700))
	for _, kind := range []string{"upload", "download"} {
		for _, command := range []string{"resume", "status", "cancel", "operations"} {
			t.Run(kind+"/"+command, func(t *testing.T) {
				id := newID()
				path := filepath.Join(c.folder(token), id)
				dest := t.TempDir() + "/output"
				op := fileapi.Operation{Type: kind, ID: id, Status: "pending", Name: "source"}
				if kind == "upload" {
					op.Name = "new"
					op.Digest = strings.Repeat("a", 64)
					check(t, s.RegisterUpload("u", id, op.Name))
					check(t, saveRecord(path, op))
					check(t, os.WriteFile(path+".bin", []byte("encrypted"), 0600))
				} else {
					check(t, s.RegisterDownload("u", id, op.Name))
					check(t, saveRecord(path, downloadPlan{Operation: op, Destination: dest, Algorithm: "magenta"}))
				}
				_, e := db.Exec("UPDATE operations SET updated_at=1 WHERE id=?", id)
				check(t, e)
				switch command {
				case "resume":
					if err := c.Resume(t.Context(), token, id); !errors.Is(err, ErrExpired) {
						t.Fatal(err)
					}
				case "operations":
					list, e := c.Operations(t.Context(), token)
					check(t, e)
					if len(list) == 0 || list[0].ID != id || list[0].Status != "expired" {
						t.Fatal(list)
					}
				default:
					o, e := c.Operation(t.Context(), token, id, command == "cancel")
					check(t, e)
					if o.Status != "expired" {
						t.Fatal(o)
					}
				}
				for _, p := range []string{dest, path, path + ".bin"} {
					if _, e := os.Stat(p); !os.IsNotExist(e) {
						t.Fatal(p, e)
					}
				}
				if err := c.Resume(t.Context(), token, id); !errors.Is(err, ErrExpired) {
					t.Fatal(err)
				}
			})
		}
	}
	var count int
	check(t, db.QueryRow("SELECT count(*) FROM operations WHERE status='expired'").Scan(&count))
	if count != 8 {
		t.Fatal(count)
	}
}
