package filestore

import (
	"errors"
	"log"
	"time"

	"coursework/internal/fileapi"
)

const pendingTTL = 1 * time.Minute

var ErrExpired = errors.New("operation expired")

func (s *Store) expiryLoop() {
	tick := time.NewTicker(10 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-tick.C:
			if err := s.expirePending(); err != nil {
				log.Printf("expire pending operations: %v", err)
			}
		}
	}
}

// All changes of activity and publication state are serialized by Store.mu.
func (s *Store) touch(user, id string) error {
	_, e := s.db.Exec("UPDATE operations SET updated_at=? WHERE login=? AND id=? AND status='pending'", s.now().UnixNano(), user, id)
	return e
}

func (s *Store) expirePending() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, e := s.db.Query("SELECT login,id FROM operations WHERE status='pending' AND claim='' AND updated_at<=?", s.now().Add(-pendingTTL).UnixNano())
	if e != nil {
		return e
	}
	// Release the single SQLite connection before reconciliation.
	type candidate struct{ user, id string }
	var due []candidate
	for rows.Next() {
		var c candidate
		if e = rows.Scan(&c.user, &c.id); e != nil {
			rows.Close()
			return e
		}
		due = append(due, c)
	}
	if e = rows.Err(); e != nil {
		return e
	}
	var result error
	for _, c := range due {
		if _, e = s.lookup(c.user, c.id); e != nil {
			result = errors.Join(result, e)
		}
	}
	return result
}

func (s *Store) expire(user string, o fileapi.Operation, updated int64, claim string) (fileapi.Operation, error) {
	key := user + "/" + o.ID
	if o.Status != fileapi.Pending || claim != "" || len(s.active[key]) != 0 || len(s.downloads[key]) != 0 || updated > s.now().Add(-pendingTTL).UnixNano() {
		return o, nil
	}
	// A link may have succeeded before SQLite committed the upload.
	if o.Type == fileapi.Upload {
		if e := s.reconcile(user, o); e != nil {
			return o, e
		}
	}
	res, e := s.db.Exec("UPDATE operations SET status='expired',updated_at=? WHERE login=? AND id=? AND status='pending' AND claim=''", s.now().UnixNano(), user, o.ID)
	if e != nil {
		return o, e
	}
	n, e := res.RowsAffected()
	if e != nil {
		return o, e
	}
	if n == 0 {
		return s.lookup(user, o.ID)
	}
	o.Status = fileapi.Expired
	return o, nil
}
