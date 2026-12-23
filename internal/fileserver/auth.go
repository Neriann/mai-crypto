package fileserver

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
	"coursework/internal/validation"
)

func (s *Server) credentials(w http.ResponseWriter, r *http.Request, register bool) {
	var input fileapi.Credentials
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, fileapi.MaxCredentials))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF ||
		!validation.ValidLogin(input.Login) || len(input.Password) < 8 || len(input.Password) > 256 {
		fail(w, http.StatusBadRequest, "login must use 1–64 ASCII letters, digits, underscores or hyphens; password must be 8–256 bytes")
		return
	}
	if register {
		if err := s.auth.Register(input.Login, input.Password); err != nil {
			storeError(w, err)
			return
		}
		w.WriteHeader(http.StatusCreated)
		return
	}
	pair, err := s.auth.Authenticate(input.Login, input.Password)
	s.sessionResponse(w, pair, err)
}

func (s *Server) issue(w http.ResponseWriter, refresh string) {
	pair, err := s.auth.Refresh(refresh)
	s.sessionResponse(w, pair, err)
}

func (s *Server) sessionResponse(w http.ResponseWriter, pair fileapi.Session, err error) {
	switch {
	case errors.Is(err, domain.ErrCredentials):
		fail(w, http.StatusUnauthorized, "invalid login or password")
	case errors.Is(err, domain.ErrUnauthorized):
		fail(w, http.StatusUnauthorized, "invalid session")
	case err != nil:
		storeError(w, err)
	default:
		writeJSON(w, http.StatusOK, pair)
	}
}

func bearer(r *http.Request) string {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) != 64 {
		return ""
	}
	return token
}
func (s *Server) login(r *http.Request) (string, bool) {
	user, err := s.auth.Login(bearer(r))
	return user, err == nil
}
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if err := s.auth.Logout(bearer(r)); err != nil {
		if errors.Is(err, domain.ErrUnauthorized) {
			fail(w, http.StatusUnauthorized, "invalid session")
		} else {
			storeError(w, err)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
