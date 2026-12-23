package filestore

import (
	"errors"
	"fmt"
	"log/slog"
	"syscall"

	"github.com/jackc/pgx/v5/pgconn"
)

func (s *Store) transition(id, status string) {
	slog.Info("operation state changed", "operation_id", id, "status", status)
}

type startupError struct {
	stage string
	cause error
}

type startupDetail string

func (e startupDetail) Error() string { return string(e) }

func (e *startupError) Error() string {
	var detail startupDetail
	if errors.As(e.cause, &detail) {
		return e.stage + ": " + detail.Error()
	}
	return e.stage
}
func (e *startupError) Unwrap() error { return e.cause }

// LogErrorAttrs describes storage failures without including paths or driver messages.
func LogErrorAttrs(err error) []any {
	var startup *startupError
	var attrs []any
	if errors.As(err, &startup) {
		attrs = append(attrs, "stage", startup.stage)
		err = startup.cause
	}
	attrs = append(attrs, "error_type", fmt.Sprintf("%T", err))
	var detail startupDetail
	if errors.As(err, &detail) {
		attrs = append(attrs, "error", detail.Error())
	}
	var db *pgconn.PgError
	if errors.As(err, &db) {
		return append(attrs, "sqlstate", db.Code)
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return append(attrs, "error", errno.Error(), "errno", int(errno))
	}
	return attrs
}
