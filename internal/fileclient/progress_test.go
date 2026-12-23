package fileclient

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"testing"
)

func TestProgressPhases(t *testing.T) {
	c := isolated(t)
	p := new(Progress)
	ctx := WithProgress(t.Context(), p)
	c.http.Transport = transport(func(r *http.Request) (*http.Response, error) {
		if r.Method == "POST" && r.URL.Path == "/v1/operations" {
			return response(204, ""), nil
		}
		if r.Method == "HEAD" {
			return response(404, ""), nil
		}
		size, e := io.Copy(io.Discard, r.Body)
		check(t, e)
		snap := p.Snapshot()
		if snap.Stage != Send || snap.Bytes != size || size != snap.Total || p.Operation().Name != "file" {
			t.Fatal(snap)
		}
		httptrace.ContextClientTrace(r.Context()).WroteRequest(httptrace.WroteRequestInfo{})
		if p.Snapshot().Stage != Confirm {
			t.Fatal("missing confirmation phase")
		}
		return response(409, ""), nil
	})
	seedTestAccount(t, c, "token")
	source := filepath.Join(t.TempDir(), "source")
	check(t, os.WriteFile(source, []byte("hello"), 0600))
	if c.UploadAccountFile(ctx, "token", "file", "magenta", source) == nil {
		t.Fatal("sent bytes treated as success")
	}
	for _, stage := range []string{Encrypt, Verify, Decrypt, Receive} {
		r := &countedReader{bytes.NewReader([]byte("abcd")), startPhase(ctx, stage, -1)}
		_, e := io.CopyN(io.Discard, r, 2)
		check(t, e)
		if v := p.Snapshot(); v.Stage != stage || v.Bytes != 2 || v.Total != -1 {
			t.Fatal(v)
		}
	}
}
