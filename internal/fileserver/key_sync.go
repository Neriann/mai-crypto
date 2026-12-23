package fileserver

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
	"coursework/internal/server/service"
	"coursework/internal/validation"
)

type KeySyncHandler struct{ Service service.KeySyncService }

func (h KeySyncHandler) routes(mux *http.ServeMux) {
	mux.HandleFunc("POST "+fileapi.KeyExchanges, h.handle("create"))
	mux.HandleFunc("GET "+fileapi.KeyExchanges, h.handle("list"))
	mux.HandleFunc("GET "+fileapi.KeyExchanges+"/{id}", h.handle("get"))
	for _, action := range []string{"accept", "payload", "complete", "cancel"} {
		mux.HandleFunc("POST "+fileapi.KeyExchanges+"/{id}/"+action, h.handle(action))
	}
}

func (h KeySyncHandler) handle(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("id")
		var msg fileapi.KeyMessage
		var err error
		if r.Method == http.MethodPost {
			decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
			decoder.DisallowUnknownFields()
			switch action {
			case "create", "accept", "payload":
				if decoder.Decode(&msg) != nil || decoder.Decode(new(any)) != io.EOF {
					err = service.ErrKeyMessage
				}
			default:
				if decoder.Decode(new(any)) != io.EOF {
					err = service.ErrKeyMessage
				}
			}
		}
		var result any
		if err == nil {
			result, err = h.Service.Handle(bearer(r), action, id, msg)
		}
		if err != nil {
			status, message := http.StatusInternalServerError, "key exchange failed"
			switch {
			case errors.Is(err, service.ErrKeyMessage):
				status, message = http.StatusBadRequest, "invalid key exchange message"
			case errors.Is(err, domain.ErrUnauthorized):
				w.Header().Set("WWW-Authenticate", "Bearer")
				status, message = http.StatusUnauthorized, "authorization required"
			case errors.Is(err, domain.ErrNotFound):
				status, message = http.StatusNotFound, "key exchange not found"
			case errors.Is(err, domain.ErrConflict):
				status, message = http.StatusConflict, "key exchange state or role conflict"
			}
			if !validation.ValidID(id) {
				id = ""
			}
			slog.WarnContext(r.Context(), message, "action", action, "exchange_id", id, "status", status)
			fail(w, status, message)
			return
		}
		switch action {
		case "create":
			writeJSON(w, http.StatusCreated, result)
		case "list", "get":
			writeJSON(w, http.StatusOK, result)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}
}
