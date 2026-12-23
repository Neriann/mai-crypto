package filestore

import "log/slog"

func (s *Store) transition(id, status string) {
	slog.Info("operation state changed", "operation_id", id, "status", status)
}
