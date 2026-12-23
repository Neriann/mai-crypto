package service

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"errors"
	"io/fs"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
)

type authData interface {
	SaveAccount(string, []byte) error
	Account(string) ([]byte, error)
	Issue(string, string) (fileapi.Session, error)
	Login(string) (string, error)
	Logout(string) error
}

type Auth struct{ store authData }

func NewAuth(store authData) Auth { return Auth{store: store} }

const PasswordSaltSize = 16

func passwordHash(password string, salt []byte) []byte {
	hash, err := pbkdf2.Key(sha256.New, password, salt, 600_000, sha256.Size)
	if err != nil {
		panic(err) // The fixed SHA-256 output length and iteration count are valid.
	}
	return hash
}

func (a Auth) Register(login, password string) error {
	record := make([]byte, PasswordSaltSize, PasswordSaltSize+sha256.Size)
	rand.Read(record)
	record = append(record, passwordHash(password, record)...)
	return a.store.SaveAccount(login, record)
}

func (a Auth) Authenticate(login, password string) (fileapi.Session, error) {
	record, err := a.store.Account(login)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		record = make([]byte, PasswordSaltSize+sha256.Size)
	case err != nil:
		return fileapi.Session{}, err
	case len(record) != PasswordSaltSize+sha256.Size:
		return fileapi.Session{}, errors.New("invalid account record")
	}
	hash := passwordHash(password, record[:PasswordSaltSize])
	if subtle.ConstantTimeCompare(hash, record[PasswordSaltSize:]) != 1 || err != nil {
		return fileapi.Session{}, domain.ErrCredentials
	}
	return a.store.Issue(login, "")
}

func (a Auth) Refresh(refresh string) (fileapi.Session, error) {
	pair, err := a.store.Issue("", refresh)
	return pair, sessionError(err)
}

func (a Auth) Login(access string) (string, error) {
	login, err := a.store.Login(access)
	return login, sessionError(err)
}

func (a Auth) Logout(access string) error { return sessionError(a.store.Logout(access)) }

func sessionError(err error) error {
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, domain.ErrUnauthorized) {
		return domain.ErrUnauthorized
	}
	return err
}
