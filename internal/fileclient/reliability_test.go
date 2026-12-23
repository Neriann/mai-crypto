package fileclient

import (
	"bytes"
	"context"
	"coursework/internal/fileapi"
	"coursework/internal/filecrypt"
	"coursework/internal/fileserver"
	"coursework/internal/filestore"
	"coursework/internal/teststore"
	"encoding/json"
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
		s, e := teststore.New(t).Open(dir)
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
		check(t, (KeyStorage{c.state}).save(c.base, "u", make([]byte, fileapi.AccountKeySize)))
		source := filepath.Join(t.TempDir(), "source")
		check(t, os.WriteFile(source, []byte("hello"), 0600))
		e = c.UploadAccountFile(t.Context(), token, "report", "magenta", source)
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
		if got := strings.Join(requests, ","); lost && got != "HEAD,POST,HEAD,PUT,GET" || !lost && got != "HEAD,POST,HEAD,PUT,GET,POST,GET,PUT" {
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
	key := make([]byte, fileapi.AccountKeySize)
	plain := []byte("content")
	seedTestAccount(t, c, "token")
	sealed := sealTestAccount(t, "magenta", key, plain)
	dir := t.TempDir()
	attempt := 0
	c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" {
			if r.URL.Path == fileapi.Operations {
				return response(204, ""), nil
			}
			var p fileapi.Publication
			check(t, json.NewDecoder(r.Body).Decode(&p))
			o := fileapi.Operation{ID: strings.Split(r.URL.Path, "/")[3], Type: fileapi.Download, Digest: p.Digest, Status: fileapi.Pending}
			if strings.HasSuffix(r.URL.Path, "/complete") {
				o.Status = fileapi.Completed
			}
			b, _ := json.Marshal(o)
			return response(200, string(b)), nil
		}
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
	check(t, c.DownloadAccountFile(t.Context(), "token", "file", dir+"/file"))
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

func TestRegistrationBeforeEncryption(t *testing.T) {
	database := teststore.New(t)
	c := isolated(t)
	dir := t.TempDir()
	s, e := database.Open(dir)
	check(t, e)
	defer func() { s.Close() }()
	check(t, s.SaveAccount("u", make([]byte, 48)))
	var requests []string
	offline := false
	connect := func() string {
		pair, e := s.Issue("u", "")
		check(t, e)
		c.saveSession("u", pair)
		handler := fileserver.New(s)
		c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
			requests = append(requests, r.Method)
			if offline {
				return nil, io.ErrUnexpectedEOF
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, r)
			if r.Method == "POST" && r.URL.Path == fileapi.Operations {
				if rec.Code != 204 {
					t.Fatal(rec.Code)
				}
				return nil, io.ErrUnexpectedEOF // registration committed, response lost
			}
			return rec.Result(), nil
		})
		return pair.Token
	}
	token := connect()
	var id string
	ctx := t.Context()
	key := make([]byte, fileapi.AccountKeySize)
	plain := []byte("original")
	e = c.prepare(ctx, token, "file", func(w io.Writer) error {
		ids, e := c.Local(token)
		check(t, e)
		list, e := c.Operations(ctx, token)
		check(t, e)
		if len(ids) != 1 || len(list) != 1 || list[0].ID != ids[0] || list[0].Status != "pending" || list[0].Digest != "" {
			t.Fatal(ids, list)
		}
		id = ids[0]
		if e = c.Resume(ctx, token, id); e == nil {
			t.Fatal("partial container accepted")
		}
		if active := c.Active(token); len(active) != 1 || active[0] != id {
			t.Fatal(active)
		}
		// Shut down the store before the second HEAD, during local encryption.
		offline = true
		check(t, s.Close())
		return filecrypt.SealAccountStream("magenta", key, bytes.NewReader(plain), w)
	})
	if e == nil || !strings.Contains(e.Error(), id) || strings.Join(requests, ",") != "POST,GET,GET,HEAD,HEAD,HEAD" {
		t.Fatal(e, requests)
	}
	path := filepath.Join(c.folder(token), id+".bin")
	saved, e := os.ReadFile(path)
	check(t, e)
	s, e = database.Open(dir)
	check(t, e)
	c, e = New(c.base)
	check(t, e)
	offline = false
	token = connect()
	list, e := c.Operations(ctx, token)
	check(t, e)
	if len(list) != 1 || list[0].ID != id || list[0].Status != "pending" {
		t.Fatal(list)
	}
	check(t, c.Resume(ctx, token, id))
	list, e = c.Operations(ctx, token)
	check(t, e)
	if len(list) != 1 || list[0].ID != id || list[0].Status != "completed" {
		t.Fatal(list)
	}
	got, e := os.ReadFile(dir + "/files/u/file")
	check(t, e)
	if !bytes.Equal(saved, got) {
		t.Fatal("container changed")
	}
	if _, e = os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("container not cleaned")
	}
}

func TestCancelDuringPreparation(t *testing.T) {
	c := isolated(t)
	s, e := teststore.New(t).Open(t.TempDir())
	check(t, e)
	defer s.Close()
	check(t, s.SaveAccount("u", make([]byte, 48)))
	pair, e := s.Issue("u", "")
	check(t, e)
	c.saveSession("u", pair)
	handler := fileserver.New(s)
	c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if r.Method == "PUT" {
			t.Fatal("cancelled upload sent")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		return rec.Result(), nil
	})
	p := new(Progress)
	ctx := WithProgress(t.Context(), p)
	e = c.prepare(ctx, pair.Token, "file", func(w io.Writer) error {
		id := p.Operation().ID
		if !filestore.ValidID(id) {
			t.Fatal("missing id")
		}
		o, e := c.Operation(ctx, pair.Token, id, true)
		check(t, e)
		if o.Status != "cancelled" {
			t.Fatal(o)
		}
		_, e = w.Write([]byte("late"))
		return e
	})
	if !errors.Is(e, ErrCancelled) {
		t.Fatal(e)
	}
	entries, e := os.ReadDir(c.folder(pair.Token))
	check(t, e)
	if len(entries) != 0 {
		t.Fatal(entries)
	}
}

func sealTestAccount(t *testing.T, algorithm string, key, plain []byte) []byte {
	t.Helper()
	var wire bytes.Buffer
	check(t, filecrypt.SealAccountStream(algorithm, key, bytes.NewReader(plain), &wire))
	return wire.Bytes()
}
