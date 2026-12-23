package domain

import "errors"

var (
	ErrCredentials         = errors.New("invalid login or password")
	ErrUnauthorized        = errors.New("invalid session")
	ErrDraining            = errors.New("server is shutting down")
	ErrName                = errors.New("invalid login or file name")
	ErrConflict            = errors.New("already exists")
	ErrNotFound            = errors.New("file not found")
	ErrTransactionRetry    = errors.New("transaction conflict")
	ErrDatabaseUnavailable = errors.New("database unavailable")
	ErrEmpty               = errors.New("empty file body")
)
