package fileserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"coursework/internal/fileapi"
	"coursework/internal/teststore"
)

func TestKeySyncRequestsAndSessionRotation(t *testing.T) {
	store, err := teststore.New(t).Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.SaveAccount("u", make([]byte, 48)); err != nil {
		t.Fatal(err)
	}
	issue := func(login, refresh string) fileapi.Session {
		t.Helper()
		p, err := store.Issue(login, refresh)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	receiver, sender := issue("u", ""), issue("u", "")
	h := New(store)
	request := func(pair fileapi.Session, method, suffix string, body []byte, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, fileapi.KeyExchanges+suffix, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+pair.Token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s %s returned %d, want %d", method, suffix, w.Code, want)
		}
		return w
	}
	makeBody := func(value any) []byte {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	body := makeBody(fileapi.KeyMessage{RequestID: strings.Repeat("a", 32), Public: bytes.Repeat([]byte{3}, 256)})
	reply := request(receiver, http.MethodPost, "", body, http.StatusCreated)
	var x fileapi.KeyExchange
	if err := json.Unmarshal(reply.Body.Bytes(), &x); err != nil {
		t.Fatal(err)
	}
	rotated := issue("", receiver.Refresh)
	request(receiver, http.MethodGet, "/"+x.ID, nil, http.StatusUnauthorized)
	replay := request(rotated, http.MethodPost, "", body, http.StatusCreated)
	if !bytes.Equal(replay.Body.Bytes(), reply.Body.Bytes()) {
		t.Fatal("creation retry opened another exchange")
	}
	request(rotated, http.MethodPost, "", bytes.Repeat([]byte(" "), 2049), http.StatusBadRequest)
	accept := makeBody(fileapi.KeyMessage{Public: bytes.Repeat([]byte{5}, 256)})
	request(rotated, http.MethodPost, "/"+x.ID+"/accept", accept, http.StatusConflict)
	request(sender, http.MethodPost, "/"+x.ID+"/accept", accept, http.StatusNoContent)
	request(sender, http.MethodPost, "/"+x.ID+"/accept", accept, http.StatusNoContent)
	request(sender, http.MethodPost, "/"+x.ID+"/accept",
		makeBody(fileapi.KeyMessage{Public: bytes.Repeat([]byte{6}, 256)}), http.StatusConflict)
	request(rotated, http.MethodPost, "/"+x.ID+"/cancel", nil, http.StatusNoContent)
	request(sender, http.MethodPost, "/"+x.ID+"/cancel", nil, http.StatusNoContent)
	request(rotated, http.MethodPost, "/"+x.ID+"/complete", nil, http.StatusConflict)
}
