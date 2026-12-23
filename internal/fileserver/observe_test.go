package fileserver

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"

	"coursework/internal/fileapi"
	"coursework/internal/teststore"
)

func TestRequestLogsExcludeSecrets(t *testing.T) {
	store, err := teststore.New(t).Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	defer slog.SetDefault(previous)

	token := strings.Repeat("secret!", 9) + "x"
	request := httptest.NewRequest(http.MethodPost, fileapi.Refresh+"?private=hidden-value", strings.NewReader("private-body"))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Operation-ID", "invalid-user-input")
	w := httptest.NewRecorder()
	New(store).ServeHTTP(w, request)

	var event map[string]any
	if err := json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusUnauthorized || event["level"] != "WARN" ||
		event["route"] != "POST "+fileapi.Refresh || event["request_id"] != w.Header().Get("X-Request-ID") {
		t.Fatal(event)
	}
	for _, secret := range []string{token, "hidden-value", "invalid-user-input", "private-body"} {
		if strings.Contains(output.String(), secret) {
			t.Fatal("request data leaked into log")
		}
	}
}

func TestStorageErrorLogSanitizesPath(t *testing.T) {
	var output bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&output, nil)))
	defer slog.SetDefault(previous)

	w := httptest.NewRecorder()
	w.Header().Set("X-Request-ID", "request-test")
	storeError(w, &os.PathError{Op: "open", Path: "/private/secret-file", Err: syscall.ENOSPC})
	var event map[string]any
	if err := json.Unmarshal(output.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusInternalServerError || event["errno"] != float64(syscall.ENOSPC) ||
		event["request_id"] != "request-test" || strings.Contains(output.String(), "secret-file") {
		t.Fatal(event)
	}
}
