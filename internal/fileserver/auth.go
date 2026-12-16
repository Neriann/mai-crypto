package fileserver

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strings"

	"coursework/internal/fileapi"
	"coursework/internal/filestore"
)

const saltSize = 16

func passwordHash(password string, salt []byte) []byte {
	hash, err := pbkdf2.Key(sha256.New, password, salt, 600_000, sha256.Size)
	if err != nil {
		panic(err) // The fixed SHA-256 output length and iteration count are valid.
	}
	return hash
}

func (s *Server) credentials(w http.ResponseWriter, r *http.Request, register bool) {
	var input fileapi.Credentials
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, fileapi.MaxCredentials))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF ||
		!filestore.ValidLogin(input.Login) || len(input.Password) < 8 || len(input.Password) > 256 {
		fail(w, http.StatusBadRequest, "login must use 1–64 ASCII letters, digits, underscores or hyphens; password must be 8–256 bytes")
		return
	}
	if register {
		record := make([]byte, saltSize, saltSize+sha256.Size)
		rand.Read(record)
		record = append(record, passwordHash(input.Password, record)...)
		if err := s.store.SaveAccount(input.Login, record); err != nil {
			storeError(w, err)
			return
		}
		w.WriteHeader(http.StatusCreated)
		return
	}
	record, err := s.store.Account(input.Login)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		record = make([]byte, saltSize+sha256.Size)
	case err != nil || len(record) != saltSize+sha256.Size:
		fail(w, http.StatusInternalServerError, "storage error")
		return
	}
	hash := passwordHash(input.Password, record[:saltSize])
	if subtle.ConstantTimeCompare(hash, record[saltSize:]) != 1 || err != nil {
		fail(w, http.StatusUnauthorized, "invalid login or password")
		return
	}
	s.issue(w, input.Login, "")
}
func (s *Server) issue(w http.ResponseWriter, user, refresh string) {
	pair, err := s.store.Issue(user, refresh)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, filestore.ErrUnauthorized) {
		fail(w, 401, "invalid session")
		return
	}
	if err != nil {
		storeError(w, err)
		return
	}
	writeJSON(w, 200, pair)
}
func bearer(r *http.Request) string {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) != 64 {
		return ""
	}
	return token
}
func (s *Server) login(r *http.Request) (string, bool) {
	user, err := s.store.Login(bearer(r))
	return user, err == nil
}
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if err := s.store.Logout(bearer(r)); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			fail(w, 401, "invalid session")
		} else {
			storeError(w, err)
		}
		return
	}
	w.WriteHeader(204)
}
