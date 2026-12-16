package fileserver

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"coursework/internal/fileapi"
	"coursework/internal/filestore"
)

const (
	saltSize   = 16
	sessionTTL = 8 * time.Hour
)

type session struct {
	login   string
	expires time.Time
}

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
	token := make([]byte, 32)
	rand.Read(token)
	now := time.Now()
	s.mu.Lock()
	for key, value := range s.sessions {
		if !now.Before(value.expires) {
			delete(s.sessions, key)
		}
	}
	s.sessions[sha256.Sum256(token)] = session{login: input.Login, expires: now.Add(sessionTTL)}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, fileapi.Session{Token: hex.EncodeToString(token)})
}

func (s *Server) login(r *http.Request) (string, bool) {
	key, ok := sessionKey(r)
	if !ok {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	current, ok := s.sessions[key]
	if !ok || !time.Now().Before(current.expires) {
		delete(s.sessions, key)
		return "", false
	}
	return current.login, true
}

func sessionKey(r *http.Request) ([sha256.Size]byte, bool) {
	value, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(value) != 64 {
		return [sha256.Size]byte{}, false
	}
	token, err := hex.DecodeString(value)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(token), true
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, _ string) {
	key, _ := sessionKey(r) // withLogin has validated the bearer token.
	s.mu.Lock()
	delete(s.sessions, key)
	s.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}
