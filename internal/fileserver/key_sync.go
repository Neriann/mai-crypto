package fileserver

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
	"coursework/internal/filestore"
	"coursework/internal/server/service"
	"coursework/internal/validation"
)

type KeySyncHandler struct{ Service service.KeySyncService }

func (h KeySyncHandler) routes(mux *http.ServeMux) {
	mux.HandleFunc("POST "+fileapi.AccountKeyInit, h.initAccountKey)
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
			result, err = h.Service.Handle(r.Context(), bearer(r), action, id, msg)
		}
		if err != nil {
			status, message := http.StatusInternalServerError, "key exchange failed"
			switch {
			case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded),
				errors.Is(err, domain.ErrDatabaseUnavailable), errors.Is(err, domain.ErrTransactionRetry):
				storeError(w, err)
				return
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
			attrs := []any{"action", action, "exchange_id", id, "status", status}
			if status == http.StatusInternalServerError {
				attrs = append(attrs, filestore.LogErrorAttrs(err)...)
			}
			slog.WarnContext(r.Context(), message, attrs...)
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

func (h KeySyncHandler) initAccountKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var input fileapi.AccountKeyInitialization
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
		fail(w, http.StatusBadRequest, "invalid account key initialization request")
		return
	}
	switch err := h.Service.InitAccountKey(r.Context(), bearer(r), input.ID); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, domain.ErrUnauthorized):
		w.Header().Set("WWW-Authenticate", "Bearer")
		fail(w, http.StatusUnauthorized, "authorization required")
	case errors.Is(err, service.ErrKeyMessage):
		fail(w, http.StatusBadRequest, "invalid account key initialization ID")
	case errors.Is(err, domain.ErrConflict):
		fail(w, http.StatusConflict, "ключ аккаунта уже существует. Выполните key-sync")
	case errors.Is(err, service.ErrLegacyAccountKey):
		fail(w, http.StatusPreconditionFailed, "состояние ключа прежней учётной записи неизвестно. Выполните key-sync с клиента, где есть ключ")
	default:
		storeError(w, err)
	}
}
