package filestore

import (
	"errors"
	"fmt"
	"log/slog"
	"syscall"

	"github.com/mattn/go-sqlite3"
)

func (s *Store) transition(id, status string) {
	slog.Info("operation state changed", "operation_id", id, "status", status)
}

type startupError struct {
	stage string
	cause error
}

func (e *startupError) Error() string { return e.stage + ": " + e.cause.Error() }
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
	var db sqlite3.Error
	if errors.As(err, &db) {
		return append(attrs, "error", db.Code.Error(), "sqlite_code", int(db.Code), "sqlite_extended_code", int(db.ExtendedCode))
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return append(attrs, "error", errno.Error(), "errno", int(errno))
	}
	return attrs
}
