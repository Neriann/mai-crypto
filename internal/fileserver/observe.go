package fileserver

import (
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"time"

	"coursework/internal/fileapi"
	"coursework/internal/validation"
)

type requestResponse struct {
	http.ResponseWriter
	status int
}

func (w *requestResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *requestResponse) WriteHeader(status int) {
	if w.status == 0 && status >= 200 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *requestResponse) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func observe(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		var random [16]byte
		rand.Read(random[:])
		id := hex.EncodeToString(random[:])
		w.Header().Set("X-Request-ID", id)
		response := &requestResponse{ResponseWriter: w}
		if r.Method != http.MethodPost || r.URL.Path != fileapi.Login {
			slog.DebugContext(r.Context(), "http request received", "request_id", id, "method", r.Method)
		}
		defer func() {
			failure := recover()
			status := response.status
			// Login rejections are logged by the handler with sampling.
			if status == http.StatusTooManyRequests && r.Pattern == "POST "+fileapi.Login && failure == nil {
				return
			}
			if status == 0 {
				status = http.StatusOK
				if failure != nil {
					status = http.StatusInternalServerError
				}
			}
			duration := time.Since(start)
			attrs := []any{"method", r.Method, "route", r.Pattern, "status", status,
				"request_id", id, "duration", duration, "aborted", failure != nil}
			attrs = operationAttrs(r, attrs)
			message := "http request completed"
			switch r.Pattern {
			case "POST " + fileapi.Login, "POST " + fileapi.Refresh:
				message = "authentication completed"
			case "PUT " + fileapi.Files + "/{name}":
				message = "upload finished"
			case "GET " + fileapi.Files + "/{name}":
				if r.Method == http.MethodGet {
					message = "download finished"
				}
			}
			level := slog.LevelInfo
			if status >= 500 {
				level = slog.LevelError
			} else if status >= 400 || failure != nil {
				level = slog.LevelWarn
			}
			slog.Log(r.Context(), level, message, attrs...)
			if failure != nil {
				panic(failure)
			}
		}()
		next.ServeHTTP(response, r)
	})
}

func operationAttrs(r *http.Request, attrs []any) []any {
	operation := r.PathValue("id")
	if operation == "" {
		operation = r.Header.Get("Operation-ID")
	}
	if validation.ValidID(operation) {
		return append(attrs, "operation_id", operation)
	}
	return attrs
}

func logTransferStart(w http.ResponseWriter, r *http.Request) {
	slog.InfoContext(r.Context(), "transfer started", operationAttrs(r, []any{
		"request_id", w.Header().Get("X-Request-ID"), "method", r.Method, "route", r.Pattern,
	})...)
}
