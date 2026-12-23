package fileserver

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"context"
	"coursework/internal/domain"
	"coursework/internal/fileapi"
	"coursework/internal/filestore"
	"coursework/internal/server/loginlimit"
	"coursework/internal/server/service"
)

type Server struct {
	store      *filestore.Store
	auth       service.Auth
	loginLimit *loginlimit.LoginAttemptLimiter
	loginLogMu sync.Mutex
	loginLogs  map[string]time.Time
}

func New(store *filestore.Store) http.Handler {
	return newHandler(store, service.NewAuth(store))
}

func newHandler(store *filestore.Store, auth service.Auth) http.Handler {
	s := &Server{
		store: store, auth: auth, loginLimit: loginlimit.New(),
		loginLogs: make(map[string]time.Time),
	}
	mux := http.NewServeMux()
	(KeySyncHandler{Service: store.KeySync()}).routes(mux)
	mux.HandleFunc("POST "+fileapi.Register, func(w http.ResponseWriter, r *http.Request) {
		s.credentials(w, r, true)
	})
	mux.HandleFunc("POST "+fileapi.Login, func(w http.ResponseWriter, r *http.Request) {
		s.credentials(w, r, false)
	})
	mux.HandleFunc("POST "+fileapi.Logout, s.logout)
	mux.HandleFunc("POST "+fileapi.Refresh, func(w http.ResponseWriter, r *http.Request) { s.issue(w, r) })
	mux.HandleFunc("POST "+fileapi.Operations, s.withLogin(s.registerOperation))
	mux.HandleFunc("GET "+fileapi.Operations, s.withLogin(s.operations))
	mux.HandleFunc("GET "+fileapi.Operations+"/{id}", s.withLogin(s.operations))
	mux.HandleFunc("POST "+fileapi.Operations+"/{id}/publication/{action}", s.withLogin(s.publishDownload))
	mux.HandleFunc("POST "+fileapi.Operations+"/{id}/cancel", s.withLogin(s.operations))
	mux.HandleFunc("GET "+fileapi.Files, s.withLogin(s.list))
	mux.HandleFunc("PUT "+fileapi.Files+"/{name}", s.withLogin(s.save))
	mux.HandleFunc("GET "+fileapi.Files+"/{name}", s.withLogin(s.download))
	mux.HandleFunc("HEAD "+fileapi.Files+"/{name}", s.withLogin(s.stat))
	mux.HandleFunc("DELETE "+fileapi.Files+"/{name}", s.withLogin(s.delete))
	return observe(mux)
}

func (s *Server) withLogin(action func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		login, err := s.auth.Login(r.Context(), bearer(r))
		if err != nil && !errors.Is(err, domain.ErrUnauthorized) {
			storeError(w, err)
			return
		}
		if err != nil {
			w.Header().Set("WWW-Authenticate", "Bearer")
			fail(w, http.StatusUnauthorized, "authorization required")
			return
		}
		action(w, r, login)
	}
}

func (s *Server) list(w http.ResponseWriter, _ *http.Request, login string) {
	files, err := s.store.List(login)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, files)
}

func (s *Server) save(w http.ResponseWriter, r *http.Request, login string) {
	name := r.PathValue("name")
	if !filestore.ValidName(name) {
		storeError(w, filestore.ErrName)
		return
	}
	logTransferStart(w, r)
	o, err := s.store.Upload(login, r.Header.Get("Operation-ID"), name, r.Header.Get("Content-SHA256"), r.Body)
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, 201, o)
}
func (s *Server) operations(w http.ResponseWriter, r *http.Request, user string) {
	var v any
	var err error
	if id := r.PathValue("id"); id != "" {
		v, err = s.store.OperationWithType(user, id, r.Method == "POST", r.URL.Query().Get("type"))
	} else {
		v, err = s.store.Operations(user)
	}
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, 200, v)
}
func (s *Server) stat(w http.ResponseWriter, r *http.Request, login string) {
	file, err := s.store.OpenFile(login, r.PathValue("name"))
	if err != nil {
		storeError(w, err)
		return
	}
	file.Close()
	w.WriteHeader(http.StatusOK)
}

func (s *Server) download(w http.ResponseWriter, r *http.Request, login string) {
	file, err := s.store.OpenDownload(login, r.Header.Get("Operation-ID"), r.PathValue("name"))
	if err != nil {
		storeError(w, err)
		return
	}
	defer file.Close()
	logTransferStart(w, r)
	info, err := file.Stat()
	if err != nil {
		storeError(w, err)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.Header().Set("Content-Type", "application/octet-stream")
	_, err = io.CopyBuffer(w, struct{ io.Reader }{file}, make([]byte, 64*1024))
	if err != nil {
		panic(http.ErrAbortHandler)
	}
}

func (s *Server) delete(w http.ResponseWriter, r *http.Request, login string) {
	if err := s.store.Delete(login, r.PathValue("name")); err != nil {
		storeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func storeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, filestore.ErrDraining):
		fail(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, context.Canceled):
		fail(w, http.StatusRequestTimeout, "request canceled")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, domain.ErrDatabaseUnavailable), errors.Is(err, domain.ErrTransactionRetry):
		slog.Warn("storage temporarily unavailable", append([]any{"request_id", w.Header().Get("X-Request-ID")}, filestore.LogErrorAttrs(err)...)...)
		fail(w, http.StatusServiceUnavailable, "storage temporarily unavailable")
	case errors.Is(err, domain.ErrUnauthorized):
		w.Header().Set("WWW-Authenticate", "Bearer")
		fail(w, http.StatusUnauthorized, "authorization required")
	case errors.Is(err, filestore.ErrName), errors.Is(err, filestore.ErrEmpty):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, filestore.ErrExpired):
		fail(w, http.StatusGone, err.Error())
	case errors.Is(err, filestore.ErrConflict):
		fail(w, http.StatusConflict, err.Error())
	case errors.Is(err, filestore.ErrNotFound):
		fail(w, http.StatusNotFound, err.Error())
	default:
		slog.Error("storage operation failed", append([]any{"request_id", w.Header().Get("X-Request-ID")}, filestore.LogErrorAttrs(err)...)...)
		fail(w, http.StatusInternalServerError, "storage error")
	}
}

func fail(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, fileapi.Error{Message: message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func (s *Server) registerOperation(w http.ResponseWriter, r *http.Request, user string) {
	var intent fileapi.UploadIntent
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	dec.DisallowUnknownFields()
	if dec.Decode(&intent) != nil || dec.Decode(new(any)) != io.EOF {
		fail(w, http.StatusBadRequest, "invalid operation registration")
		return
	}
	var err error
	switch intent.Type {
	case "", fileapi.Upload:
		err = s.store.RegisterUpload(user, intent.ID, intent.Name)
	case fileapi.Download:
		err = s.store.RegisterDownload(user, intent.ID, intent.Name)
	default:
		fail(w, 400, "invalid operation type")
		return
	}
	if err != nil {
		storeError(w, err)
		return
	}
	slog.InfoContext(r.Context(), "operation registered", "request_id", w.Header().Get("X-Request-ID"), "operation_id", intent.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) publishDownload(w http.ResponseWriter, r *http.Request, user string) {
	var p fileapi.Publication
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&p) != nil {
		fail(w, 400, "invalid publication")
		return
	}
	o, e := s.store.PublishDownload(user, r.PathValue("id"), r.PathValue("action"), p.Ticket, p.Digest)
	if e != nil {
		storeError(w, e)
		return
	}
	writeJSON(w, 200, o)
}
