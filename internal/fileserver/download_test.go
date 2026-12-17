package fileserver

import (
	"coursework/internal/filestore"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type gatedResponse struct {
	*httptest.ResponseRecorder
	first, next chan struct{}
}

func (w gatedResponse) Write(p []byte) (int, error) {
	if w.Body.Len() == 0 {
		close(w.first)
		<-w.next
	}
	return w.ResponseRecorder.Write(p)
}
func TestCancelOtherSessionDownload(t *testing.T) {
	s, e := filestore.Open(t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	id := strings.Repeat("a", 32)
	for _, err := range []error{s.SaveAccount("u", make([]byte, 48)), s.Save("u", "file", make([]byte, 256*1024)), s.RegisterDownload("u", id, "file")} {
		if err != nil {
			t.Fatal(err)
		}
	}
	h := New(s)
	request := func(method, path string) *http.Request {
		p, e := s.Issue("u", "")
		if e != nil {
			t.Fatal(e)
		}
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer "+p.Token)
		return r
	}
	r := request("GET", "/v1/files/file")
	r.Header.Set("Operation-ID", id)
	cancel := request("POST", "/v1/operations/"+id+"/cancel")
	w := gatedResponse{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
	done := make(chan any, 1)
	go func() { defer func() { done <- recover() }(); h.ServeHTTP(w, r) }()
	select {
	case <-w.first:
	case p := <-done:
		t.Fatalf("premature end %v", p)
	}
	result := httptest.NewRecorder()
	h.ServeHTTP(result, cancel)
	close(w.next)
	if p := <-done; p != http.ErrAbortHandler || result.Code != 200 || w.Body.Len() != 64*1024 {
		t.Fatalf("panic %v status %d sent %d", p, result.Code, w.Body.Len())
	}
}

func TestExpiredHTTP(t *testing.T) {
	dir := t.TempDir()
	s, e := filestore.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	up, down := strings.Repeat("a", 32), strings.Repeat("b", 32)
	for _, err := range []error{s.SaveAccount("u", make([]byte, 48)), s.Save("u", "source", []byte("original")), s.RegisterDownload("u", down, "source"), s.RegisterUpload("u", up, "output")} {
		if err != nil {
			t.Fatal(err)
		}
	}
	pair, e := s.Issue("u", "")
	if e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite3", dir+"/state.db")
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	if _, e = db.Exec("UPDATE operations SET updated_at=1"); e != nil {
		t.Fatal(e)
	}
	h := New(s)
	for _, tc := range []struct{ method, path, id, body string }{
		{"PUT", "/v1/files/output", up, "new"},
		{"GET", "/v1/files/source", down, ""},
		{"POST", "/v1/operations", up, `{"operation_id":"` + up + `","name":"output","type":"upload"}`},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		r.Header.Set("Authorization", "Bearer "+pair.Token)
		r.Header.Set("Operation-ID", tc.id)
		r.Header.Set("Content-SHA256", strings.Repeat("1", 64))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 410 {
			t.Fatal(tc.method, w.Code, w.Body.String())
		}
	}
	if _, e = s.OpenFile("u", "output"); !errors.Is(e, filestore.ErrNotFound) {
		t.Fatal(e)
	}
}
