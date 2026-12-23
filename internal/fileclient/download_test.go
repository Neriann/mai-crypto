package fileclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"coursework/internal/fileapi"
	"coursework/internal/filecrypt"
	"coursework/internal/fileserver"
	"coursework/internal/filestore"
	"coursework/internal/teststore"
)

type downloadCase struct {
	*Client
	store       *filestore.Store
	token, dest string
	data        []byte
	serve       transport
}

func setupDownload(t *testing.T) *downloadCase {
	return setupDownloadWithTimeout(t, filestore.DefaultPublicationTimeout)
}

func setupDownloadWithTimeout(t *testing.T, timeout time.Duration) *downloadCase {
	c := isolated(t)
	s, e := teststore.New(t).OpenWithPublicationTimeout(t.TempDir(), timeout)
	check(t, e)
	t.Cleanup(func() { s.Close() })
	check(t, s.SaveAccount("u", make([]byte, 48)))
	handler := fileserver.New(s)
	d := &downloadCase{Client: c, store: s, dest: t.TempDir() + "/output", data: bytes.Repeat([]byte{127}, 2*filecrypt.StreamBatch)}
	key := bytes.Repeat([]byte{9}, fileapi.AccountKeySize)
	check(t, (KeyStorage{c.state}).save(c.base, "u", key))
	check(t, s.Save("u", "report", sealTestAccount(t, "macguffin", key, d.data)))
	d.serve = func(r *http.Request) (*http.Response, error) {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, r)
		return rec.Result(), nil
	}
	d.login(t)
	return d
}
func (d *downloadCase) login(t *testing.T) {
	p, e := d.store.Issue("u", "")
	check(t, e)
	d.saveSession("u", p)
	d.token = p.Token
	d.http.Transport = d.serve
}
func (d *downloadCase) run(ctx context.Context) error {
	return d.DownloadAccountFile(ctx, d.token, "report", d.dest)
}
func (d *downloadCase) state(t *testing.T, status string) string {
	t.Helper()
	l, e := d.store.Operations("u")
	check(t, e)
	if len(l) != 1 || l[0].Type != "download" || l[0].Status != status {
		t.Fatal(l)
	}
	return l[0].ID
}
func (d *downloadCase) empty(t *testing.T) {
	t.Helper()
	entries, e := os.ReadDir(filepath.Dir(d.dest))
	check(t, e)
	if len(entries) != 0 {
		t.Fatal(entries)
	}
}

type blockedRead struct {
	ctx   context.Context
	ready chan struct{}
}

func (b blockedRead) Read([]byte) (int, error) { close(b.ready); <-b.ctx.Done(); return 0, b.ctx.Err() }

func TestDownloadStreamingCancel(t *testing.T) {
	d := setupDownload(t)
	ready := make(chan struct{})
	d.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		resp, e := d.serve(r)
		if r.Header.Get("Operation-ID") != "" && r.Method == "GET" {
			resp.Body = io.NopCloser(io.MultiReader(io.LimitReader(resp.Body, filecrypt.StreamBatch+100), blockedRead{r.Context(), ready}))
		}
		return resp, e
	})
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error, 1)
	go func() { done <- d.run(ctx) }()
	select {
	case <-ready:
	case e := <-done:
		t.Fatalf("ended early %v", e)
	}
	id := d.state(t, "pending")
	files, e := filepath.Glob(filepath.Dir(d.dest) + "/.mai-*/plain-*")
	check(t, e)
	if len(files) != 1 {
		t.Fatal(files)
	}
	st, e := os.Stat(files[0])
	check(t, e)
	if st.Size() != filecrypt.StreamBatch || st.Mode().Perm() != 0600 {
		t.Fatal(st)
	}
	if _, e = os.Stat(d.dest); !os.IsNotExist(e) {
		t.Fatal(e)
	}
	if e = d.Resume(ctx, d.token, id); e == nil {
		t.Fatal("parallel resume")
	}
	o, e := d.Operation(ctx, d.token, id, true)
	check(t, e)
	if o.Status != "cancelled" || !errors.Is(<-done, context.Canceled) {
		t.Fatal(o)
	}
	d.empty(t)
	d.state(t, "cancelled")
}

func TestDownloadResumeAfterLogin(t *testing.T) {
	d := setupDownload(t)
	key, err := d.accountKey(d.token)
	check(t, err)
	path := (KeyStorage{d.Client.state}).path(d.base, "u")
	check(t, os.WriteFile(path, make([]byte, fileapi.AccountKeySize), 0600))
	if e := d.run(t.Context()); !errors.Is(e, filecrypt.ErrEnvelope) {
		t.Fatal(e)
	}
	d.empty(t)
	id := d.state(t, "pending")
	var e error
	d.Client, e = New(d.base)
	check(t, e)
	d.login(t)
	check(t, os.WriteFile(path, key, 0600))
	check(t, d.Resume(t.Context(), d.token, id))
	d.state(t, "completed")
	data, e := os.ReadFile(d.dest)
	check(t, e)
	if !bytes.Equal(data, d.data) {
		t.Fatal("wrong output")
	}
}
func TestDownloadPublicationRecovery(t *testing.T) {
	for _, mode := range []string{"before-ack", "lost-reply", "collision", "link-crash", "late-ack"} {
		t.Run(mode, func(t *testing.T) {
			timeout := filestore.DefaultPublicationTimeout
			if mode == "late-ack" {
				timeout = time.Nanosecond
			}
			d := setupDownloadWithTimeout(t, timeout)
			gets := 0
			d.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
				if r.Method == "GET" && r.Header.Get("Operation-ID") != "" {
					gets++
				}
				complete := strings.HasSuffix(r.URL.Path, "/complete")
				if complete && mode != "lost-reply" {
					return response(403, ""), nil
				}
				resp, e := d.serve(r)
				if strings.HasSuffix(r.URL.Path, "/prepare") && mode == "collision" {
					check(t, os.WriteFile(d.dest, []byte("existing"), 0600))
				}
				if complete {
					return nil, io.ErrUnexpectedEOF
				}
				return resp, e
			})
			if e := d.run(t.Context()); e == nil {
				t.Fatal("expected interruption")
			}
			status := "pending"
			if mode == "lost-reply" {
				status = "completed"
			} else if mode == "late-ack" {
				status = "publication_unknown"
			}
			id := d.state(t, status)
			if gets != 1 {
				t.Fatal(gets)
			}
			data, e := os.ReadFile(d.dest)
			check(t, e)
			if mode == "collision" {
				if string(data) != "existing" {
					t.Fatal("overwritten")
				}
				o, e := d.Operation(t.Context(), d.token, id, true)
				check(t, e)
				if o.Status != "cancelled" {
					t.Fatal(o)
				}
				return
			}
			if !bytes.Equal(data, d.data) {
				t.Fatal("missing publication")
			}
			if mode == "link-crash" {
				path := filepath.Join(d.folder(d.token), id) + ".receipt"
				b, e := os.ReadFile(path)
				check(t, e)
				var r receipt
				check(t, json.Unmarshal(b, &r))
				r.Published = false
				check(t, saveRecord(path, r))
			}
			d.Client, e = New(d.base)
			check(t, e)
			d.login(t)
			o, e := d.Operation(t.Context(), d.token, id, true)
			check(t, e)
			if o.Status != "completed" {
				t.Fatal(o)
			}
			d.state(t, "completed")
			ids, e := d.Local(d.token)
			check(t, e)
			if len(ids) != 0 {
				t.Fatal(ids)
			}
		})
	}
}

func TestDownloadDisconnectAfterFirstBatch(t *testing.T) {
	d := setupDownload(t)
	attempts := 0
	var id string
	d.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		resp, err := d.serve(r)
		if r.Method == "GET" && r.Header.Get("Operation-ID") != "" {
			attempts++
			if attempts == 1 {
				id = r.Header.Get("Operation-ID")
			}
			if id != r.Header.Get("Operation-ID") || r.Header.Get("Range") != "" {
				t.Fatal("changed retry parameters")
			}
			if attempts <= 3 {
				resp.Body = io.NopCloser(io.MultiReader(io.LimitReader(resp.Body, filecrypt.StreamBatch+100), broken{bytes.NewReader(nil)}))
			}
		}
		return resp, err
	})
	if e := d.run(t.Context()); !errors.Is(e, io.ErrUnexpectedEOF) || attempts != 3 {
		t.Fatal(attempts, e)
	}
	d.empty(t)
	if d.state(t, "pending") != id {
		t.Fatal("lost ID")
	}
	list, e := d.Operations(t.Context(), d.token)
	check(t, e)
	if len(list) != 1 || list[0].ID != id || list[0].Type != "download" || list[0].Status != "pending" {
		t.Fatal(list)
	}
	check(t, d.Resume(t.Context(), d.token, id))
	if d.state(t, "completed") != id || attempts != 4 {
		t.Fatal(attempts)
	}
	data, e := os.ReadFile(d.dest)
	check(t, e)
	if !bytes.Equal(data, d.data) {
		t.Fatal("wrong output after resume")
	}
}

func TestPublicationUnknownFromOtherClient(t *testing.T) {
	owner := setupDownloadWithTimeout(t, time.Nanosecond)
	id := strings.Repeat("a", 32)
	ticket := strings.Repeat("b", 32)
	digest := strings.Repeat("c", 64)
	check(t, owner.store.RegisterDownload("u", id, "report"))
	_, err := owner.store.PublishDownload("u", id, "prepare", ticket, digest)
	check(t, err)

	other := isolated(t)
	pair, err := owner.store.Issue("u", "")
	check(t, err)
	other.saveSession("u", pair)
	other.http.Transport = owner.serve
	status, err := other.Operation(t.Context(), pair.Token, id, false)
	check(t, err)
	if status.Status != fileapi.PublicationUnknown {
		t.Fatal(status)
	}
	history, err := other.Operations(t.Context(), pair.Token)
	check(t, err)
	if len(history) != 1 || history[0].Status != fileapi.PublicationUnknown {
		t.Fatal(history)
	}
	status, err = other.Operation(t.Context(), pair.Token, id, true)
	if !errors.Is(err, ErrPublicationUnknown) || status.Status != fileapi.PublicationUnknown {
		t.Fatalf("cancel: %v, %v", status, err)
	}
	if err := other.Resume(t.Context(), pair.Token, id); !errors.Is(err, ErrPublicationUnknown) {
		t.Fatalf("resume: %v", err)
	}

	status, err = owner.store.PublishDownload("u", id, "complete", ticket, digest)
	check(t, err)
	if status.Status != fileapi.Completed {
		t.Fatal(status)
	}
}

func TestCancelAccountDownloadBeforeRegistration(t *testing.T) {
	d := setupDownload(t)
	id := newID()
	dir := d.folder(d.token)
	check(t, os.MkdirAll(dir, 0700))
	plan := downloadPlan{
		Operation:   fileapi.Operation{ID: id, Name: "report", Type: fileapi.Download, Status: fileapi.Pending},
		Destination: d.dest,
	}
	check(t, saveRecord(filepath.Join(dir, id), plan))
	got, err := d.Operation(t.Context(), d.token, id, true)
	check(t, err)
	if got.Type != fileapi.Download || got.Status != fileapi.Cancelled {
		t.Fatalf("wrong cancellation: %+v", got)
	}
}
