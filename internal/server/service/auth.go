package service

import (
	"context"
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
	SaveAccountContext(context.Context, string, []byte) error
	AccountContext(context.Context, string) ([]byte, error)
	IssueContext(context.Context, string, string) (fileapi.Session, error)
	LoginContext(context.Context, string) (string, error)
	LogoutContext(context.Context, string) error
}

type Auth struct{ store authData }

func NewAuth(store authData) Auth { return Auth{store: store} }

const (
	PasswordSaltSize   = 16
	passwordRecordSize = PasswordSaltSize + sha256.Size
	accountKeyIDSize   = fileapi.AccountKeyInitIDSize
	accountRecordSize  = passwordRecordSize + accountKeyIDSize
)

func passwordHash(password string, salt []byte) []byte {
	hash, err := pbkdf2.Key(sha256.New, password, salt, 600_000, sha256.Size)
	if err != nil {
		panic(err) // The fixed SHA-256 output length and iteration count are valid.
	}
	return hash
}

func (a Auth) Register(ctx context.Context, login, password string) error {
	record := make([]byte, accountRecordSize)
	salt := record[:PasswordSaltSize]
	rand.Read(salt)
	copy(record[PasswordSaltSize:passwordRecordSize], passwordHash(password, salt))
	return a.store.SaveAccountContext(ctx, login, record)
}

func (a Auth) Authenticate(ctx context.Context, login, password string) (fileapi.Session, error) {
	if err := ctx.Err(); err != nil {
		return fileapi.Session{}, err
	}
	record, err := a.store.AccountContext(ctx, login)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		record = make([]byte, passwordRecordSize)
	case err != nil:
		return fileapi.Session{}, err
	case len(record) != passwordRecordSize && len(record) != accountRecordSize:
		return fileapi.Session{}, errors.New("invalid account record")
	}
	if err := ctx.Err(); err != nil {
		return fileapi.Session{}, err
	}
	hash := passwordHash(password, record[:PasswordSaltSize])
	if subtle.ConstantTimeCompare(hash, record[PasswordSaltSize:passwordRecordSize]) != 1 || err != nil {
		return fileapi.Session{}, domain.ErrCredentials
	}
	if err := ctx.Err(); err != nil {
		return fileapi.Session{}, err
	}
	return a.store.IssueContext(ctx, login, "")
}

func (a Auth) Refresh(ctx context.Context, refresh string) (fileapi.Session, error) {
	pair, err := a.store.IssueContext(ctx, "", refresh)
	return pair, sessionError(err)
}

func (a Auth) Login(ctx context.Context, access string) (string, error) {
	login, err := a.store.LoginContext(ctx, access)
	return login, sessionError(err)
}

func (a Auth) Logout(ctx context.Context, access string) error {
	return sessionError(a.store.LogoutContext(ctx, access))
}

func sessionError(err error) error {
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, domain.ErrUnauthorized) {
		return domain.ErrUnauthorized
	}
	return err
}
