package fileclient

import (
	"bytes"
	"context"
	"coursework/internal/fileapi"
	"coursework/internal/filecrypt"
	"coursework/internal/fileserver"
	"coursework/internal/filestore"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func check(t *testing.T, e error) {
	t.Helper()
	if e != nil {
		t.Fatal(e)
	}
}
func isolated(t *testing.T) *Client {
	t.Setenv("MAI_STATE", t.TempDir()+"/state")
	c, e := New("https://example.test")
	check(t, e)
	return c
}
func response(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}
}
func TestOneRotation(t *testing.T) {
	c := isolated(t)
	c.saveSession("u", fileapi.Session{Token: "old", Refresh: "refresh"})
	var calls, arrived atomic.Int32
	barrier := make(chan struct{})
	c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		switch r.Header.Get("Authorization") {
		case "Bearer old":
			if arrived.Add(1) == 8 {
				close(barrier)
			}
			<-barrier
			return response(401, ""), nil
		case "Bearer refresh":
			calls.Add(1)
			return response(200, `{"token":"new","refresh":"next"}`), nil
		case "Bearer new":
			return response(200, "[]"), nil
		}
		return nil, errors.New("bad token")
	})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if _, e := c.List(t.Context(), "old"); e != nil {
				t.Error(e)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal(calls.Load())
	}
}
func TestLostReplyAndResume(t *testing.T) {
	for _, lost := range []bool{false, true} {
		c := isolated(t)
		dir := t.TempDir()
		s, e := filestore.Open(dir)
		check(t, e)
		defer s.Close()
		check(t, s.SaveAccount("u", make([]byte, 48)))
		handler := fileserver.New(s)
		var saved []byte
		var id string
		var requests []string
		offline := false
		connect := func(c *Client) string {
			p, e := s.Issue("u", "")
			check(t, e)
			c.saveSession("u", p)
			c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
				requests = append(requests, r.Method)
				if offline {
					return response(403, ""), nil
				}
				if r.Method == "PUT" {
					b, e := io.ReadAll(r.Body)
					check(t, e)
					r.Body = io.NopCloser(bytes.NewReader(b))
					if saved == nil {
						saved = b
						id = r.Header.Get("Operation-ID")
						if !lost {
							offline = true
							return nil, io.ErrUnexpectedEOF
						}
					} else if !bytes.Equal(saved, b) || id != r.Header.Get("Operation-ID") {
						t.Fatal("changed container")
					}
				}
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, r)
				if lost && r.Method == "PUT" {
					return nil, io.ErrUnexpectedEOF
				}
				return rec.Result(), nil
			})
			return p.Token
		}
		token := connect(c)
		e = c.Upload(t.Context(), token, "report", "magenta", make([]byte, 16), []byte("hello"))
		if !lost {
			if e == nil {
				t.Fatal("unknown reported as success")
			}
			c, e = New(c.base)
			check(t, e)
			token = connect(c)
			ids, e := c.Local(token)
			check(t, e)
			if len(ids) != 1 || ids[0] != id {
				t.Fatal(ids)
			}
			if _, e = c.Operation(t.Context(), token, id, true); e == nil {
				t.Fatal("offline cancellation confirmed")
			}
			offline = false
			check(t, c.Resume(t.Context(), token, id))
		} else {
			check(t, e)
		}
		if got := strings.Join(requests, ","); lost && got != "HEAD,HEAD,PUT,GET" || !lost && got != "HEAD,HEAD,PUT,GET,POST,GET,PUT" {
			t.Fatal(got)
		}
		list, e := s.Operations("u")
		check(t, e)
		if len(list) != 1 || list[0].ID != id || list[0].Status != "completed" {
			t.Fatal(list)
		}
		raw, e := os.ReadFile(dir + "/files/u/report")
		check(t, e)
		if !bytes.Equal(saved, raw) {
			t.Fatal("bytes changed")
		}
		ids, e := c.Local(token)
		check(t, e)
		if len(ids) != 0 {
			t.Fatal(ids)
		}
	}
}
func TestAbandonedWorkspace(t *testing.T) {
	if dest := os.Getenv("MAI_CHILD_DEST"); dest != "" {
		c, e := New("https://example.test")
		check(t, e)
		dir, release, e := c.workspace(dest)
		check(t, e)
		defer release()
		check(t, os.WriteFile(dir+"/plain-test", []byte("partial"), 0600))
		os.Exit(17)
	}
	c := isolated(t)
	parent := t.TempDir()
	active, release, e := c.workspace(parent + "/output")
	check(t, e)
	defer release()
	check(t, os.WriteFile(active+"/plain-active", []byte("active"), 0600))
	cmd := exec.Command(os.Args[0], "-test.run=^TestAbandonedWorkspace$")
	cmd.Env = append(os.Environ(), "MAI_CHILD_DEST="+parent+"/output")
	var exit *exec.ExitError
	if e = cmd.Run(); !errors.As(e, &exit) || exit.ExitCode() != 17 {
		t.Fatal(e)
	}
	entries, e := os.ReadDir(parent)
	check(t, e)
	if len(entries) != 2 {
		t.Fatal(entries)
	}
	_, e = New(c.base)
	check(t, e)
	entries, e = os.ReadDir(parent)
	check(t, e)
	if len(entries) != 1 || entries[0].Name() != filepath.Base(active) {
		t.Fatal(entries)
	}
	data, e := os.ReadFile(active + "/plain-active")
	check(t, e)
	if string(data) != "active" {
		t.Fatal("live job damaged")
	}
}

type broken struct{ io.Reader }

func (b broken) Read(p []byte) (int, error) { n, _ := b.Reader.Read(p); return n, io.ErrUnexpectedEOF }
func TestDownloadRestart(t *testing.T) {
	c := isolated(t)
	key := make([]byte, 16)
	plain := []byte("content")
	sealed, e := filecrypt.Seal("magenta", key, plain)
	check(t, e)
	dir := t.TempDir()
	attempt := 0
	c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		attempt++
		if r.Header.Get("Range") != "" {
			t.Fatal("range requested")
		}
		entries, e := os.ReadDir(dir)
		check(t, e)
		if len(entries) != 1 {
			t.Fatal(entries)
		}
		if attempt == 1 {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(broken{bytes.NewReader(sealed[:5])})}, nil
		}
		return response(200, string(sealed)), nil
	})
	check(t, c.DownloadFile(t.Context(), "token", "file", "magenta", key, dir+"/file"))
	got, e := os.ReadFile(dir + "/file")
	check(t, e)
	if !bytes.Equal(got, plain) || attempt != 2 {
		t.Fatal(attempt)
	}
	entries, e := os.ReadDir(dir)
	check(t, e)
	if len(entries) != 1 {
		t.Fatal(entries)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(pause(ctx, 1), context.Canceled) {
		t.Fatal("retry not cancelled")
	}
}
