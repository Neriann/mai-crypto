package filestore

import (
	"errors"
	"log/slog"
	"time"

	"coursework/internal/fileapi"
)

const pendingTTL = 24 * time.Hour

var ErrExpired = errors.New("operation expired")

func (s *Store) expiryLoop() {
	tick := time.NewTicker(max(time.Second, min(10*time.Minute, s.publicationTimeout)))
	defer tick.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-tick.C:
			if err := s.expirePending(); err != nil {
				slog.Error("operation expiry reconciliation failed", LogErrorAttrs(err)...)
			}
		}
	}
}

// All changes of activity and publication state are serialized by Store.mu.
func (s *Store) touch(user, id string) error {
	return s.journal().Touch(user, id, s.now().UnixNano())
}

func (s *Store) expirePending() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	due, e := s.journal().Due(now.Add(-pendingTTL).UnixNano(), now.Add(-s.publicationTimeout).UnixNano())
	if e != nil {
		return e
	}
	var result error
	for _, c := range due {
		if _, e = s.lookup(c.User, c.ID); e != nil {
			result = errors.Join(result, e)
		}
	}
	return result
}

func (s *Store) expire(user string, o fileapi.Operation, claim string) (fileapi.Operation, error) {
	timeout := pendingTTL
	if claim != "" {
		timeout = s.publicationTimeout
	}
	key := user + "/" + o.ID
	if o.Status != fileapi.Pending || len(s.active[key]) != 0 || len(s.downloads[key]) != 0 || o.UpdatedAt > s.now().Add(-timeout).UnixNano() {
		return o, nil
	}
	// A link may have succeeded before PostgreSQL committed the upload.
	if o.Type == fileapi.Upload {
		if e := s.reconcile(user, o); e != nil {
			return o, e
		}
	}
	now := s.now().UnixNano()
	status := fileapi.Expired
	if claim != "" {
		status = fileapi.PublicationUnknown
	}
	changed, e := s.journal().UpdatePending(user, o.ID, status, now, false)
	if e != nil {
		return o, e
	}
	if !changed {
		return s.lookup(user, o.ID)
	}
	s.transition(o.ID, status)
	o.Status = status
	o.UpdatedAt = now
	return o, nil
}
