package filestore

import (
	"context"
	"coursework/internal/fileapi"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

var ValidID = regexp.MustCompile("^[0-9a-f]{32}$").MatchString
var validDigest = regexp.MustCompile("^[0-9a-f]{64}$").MatchString

func (s *Store) lookup(user, id string) (o fileapi.Operation, err error) {
	var claim string
	o.ID = id
	err = s.db.QueryRow("SELECT kind,name,digest,status,size,created_at,updated_at,claim FROM operations WHERE login=? AND id=?", user, id).Scan(&o.Type, &o.Name, &o.Digest, &o.Status, &o.Size, &o.CreatedAt, &o.UpdatedAt, &claim)
	if errors.Is(err, sql.ErrNoRows) {
		err = ErrNotFound
	}
	if err == nil {
		return s.expire(user, o, claim)
	}
	return
}
func (s *Store) Operations(user string) ([]fileapi.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.listOperations(user, true)
}
func (s *Store) listOperations(user string, checkExpiry bool) ([]fileapi.Operation, error) {
	rows, err := s.db.Query("SELECT id,kind,name,digest,status,size,created_at,updated_at,claim FROM operations WHERE login=? ORDER BY rowid DESC", user)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []fileapi.Operation{}
	var due []int
	cutoff := s.now().Add(-pendingTTL).UnixNano()
	for rows.Next() {
		var o fileapi.Operation
		var claim string
		if err = rows.Scan(&o.ID, &o.Type, &o.Name, &o.Digest, &o.Status, &o.Size, &o.CreatedAt, &o.UpdatedAt, &claim); err != nil {
			return nil, err
		}
		if checkExpiry && o.Status == fileapi.Pending && o.UpdatedAt <= cutoff && claim == "" {
			due = append(due, len(list))
		}
		list = append(list, o)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for _, i := range due {
		if list[i], err = s.lookup(user, list[i].ID); err != nil {
			return nil, err
		}
	}
	return list, nil
}
func witness(user, id string) string { return "files/" + user + "/.op-" + id }
func (s *Store) complete(user string, o fileapi.Operation, n int64) error {
	if err := s.syncDir("files/" + user); err != nil {
		return err
	}
	if _, err := s.db.Exec("UPDATE operations SET status='completed',size=?,updated_at=? WHERE login=? AND id=?", n, s.now().UnixNano(), user, o.ID); err != nil {
		return err
	}
	return s.root.Remove(witness(user, o.ID))
}

// Keep the durable staging link until SQLite has committed. Equal bytes
// alone cannot identify the publisher when two operations target one name.
func (s *Store) reconcile(user string, o fileapi.Operation) error {
	temp := witness(user, o.ID)
	a, err := s.root.Lstat(temp)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	b, err := s.root.Lstat("files/" + user + "/" + o.Name)
	if errors.Is(err, fs.ErrNotExist) || err == nil && !os.SameFile(a, b) {
		return s.root.Remove(temp)
	}
	if err != nil {
		return err
	}
	f, err := s.root.Open(temp)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != o.Digest {
		return errors.New("published file checksum mismatch")
	}
	return s.complete(user, o, n)
}
func (s *Store) reconcileName(user, name string) error {
	list, err := s.listOperations(user, false)
	if err != nil {
		return err
	}
	for _, o := range list {
		if o.Type == fileapi.Upload && o.Status == fileapi.Pending && (name == "" || o.Name == name) {
			if err = s.reconcile(user, o); err != nil {
				return err
			}
		}
	}
	return nil
}
func (s *Store) recoverFiles() error {
	dirs, err := fs.ReadDir(s.root.FS(), "files")
	if err != nil {
		return err
	}
	for _, d := range dirs {
		user := d.Name()
		if !ValidLogin(user) || !d.IsDir() {
			continue
		}
		if err = s.reconcileName(user, ""); err != nil {
			return err
		}
		dir := "files/" + user
		entries, e := fs.ReadDir(s.root.FS(), dir)
		if e != nil {
			return e
		}
		for _, v := range entries {
			if strings.HasPrefix(v.Name(), ".body-") || strings.HasPrefix(v.Name(), ".op-") {
				if e = s.root.Remove(dir + "/" + v.Name()); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
func (s *Store) Operation(user, id string, cancel bool) (fileapi.Operation, error) {
	return s.OperationWithType(user, id, cancel, "")
}

// kind only matters when cancellation beats the first registration.
func (s *Store) OperationWithType(user, id string, cancel bool, kind string) (fileapi.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ValidID(id) || !ValidLogin(user) {
		return fileapi.Operation{}, ErrName
	}
	o, err := s.lookup(user, id)
	if cancel && errors.Is(err, ErrNotFound) {
		if kind == "" {
			kind = fileapi.Upload
		}
		if kind != fileapi.Upload && kind != fileapi.Download {
			return o, ErrName
		}
		now := s.now().UnixNano()
		_, err = s.db.Exec("INSERT INTO operations(login,id,name,digest,status,kind,created_at,updated_at) VALUES(?,?,'','','cancelled',?,?,?)", user, id, kind, now, now)
		if err != nil {
			return o, err
		}
		return s.lookup(user, id)
	}
	if err != nil || o.Status != fileapi.Pending {
		return o, err
	}
	if o.Type == fileapi.Download {
		if cancel {
			res, e := s.db.Exec("UPDATE operations SET status='cancelled',updated_at=? WHERE login=? AND id=? AND claim=''", s.now().UnixNano(), user, id)
			if e != nil {
				return o, e
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return o, ErrConflict
			}
			for f := range s.downloads[user+"/"+id] {
				f.Close()
			}
		}
		return s.lookup(user, id)
	}
	if err = s.reconcile(user, o); err != nil {
		return o, err
	}
	if cancel {
		if _, err = s.db.Exec("UPDATE operations SET status='cancelled',updated_at=? WHERE login=? AND id=? AND status='pending'", s.now().UnixNano(), user, id); err != nil {
			return o, err
		}
		for temp, stop := range s.active[user+"/"+id] {
			stop.Store(true)
			if e := s.root.Remove(temp); e != nil && !errors.Is(e, fs.ErrNotExist) {
				return o, e
			}
		}
	}
	return s.lookup(user, id)
}

// Drain stops new transfers and waits for operations created since Open.
// Registration and the transition to draining share the same lock.
func (s *Store) Drain(ctx context.Context) error {
	s.mu.Lock()
	s.draining = true
	s.mu.Unlock()

	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		var pending bool
		err := s.db.QueryRowContext(ctx, `SELECT EXISTS(
   SELECT 1 FROM operations WHERE rowid > ? AND status = 'pending'
  )`, s.startupRowID).Scan(&pending)
		if err != nil || !pending {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// RegisterUpload binds the name before encryption. The digest cannot be
// known until the client has generated the IV and sealed the container.
func (s *Store) RegisterUpload(user, id, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ValidLogin(user) || !ValidID(id) || !ValidName(name) {
		return ErrName
	}
	o, err := s.lookup(user, id)
	if err == nil {
		if o.Status == fileapi.Expired {
			return ErrExpired
		}
		if o.Type != fileapi.Upload || o.Name != name || o.Status == fileapi.Cancelled {
			return ErrConflict
		}
		return s.touch(user, id)
	}
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	if s.draining {
		return ErrDraining
	}
	if _, err = s.root.Lstat("files/" + user + "/" + name); err == nil {
		return ErrConflict
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	now := s.now().UnixNano()
	_, err = s.db.Exec("INSERT INTO operations(login,id,name,digest,status,created_at,updated_at) VALUES(?,?,?,'','pending',?,?)", user, id, name, now, now)
	return err
}

func (s *Store) beginUpload(user, id, name, sum, temp string, stop *atomic.Bool) (*os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ValidLogin(user) || !ValidName(name) || !ValidID(id) || !validDigest(sum) {
		return nil, ErrName
	}
	o, err := s.lookup(user, id)
	if errors.Is(err, ErrNotFound) {
		if s.draining {
			return nil, ErrDraining
		}
		now := s.now().UnixNano()
		_, err = s.db.Exec("INSERT INTO operations(login,id,name,digest,status,created_at,updated_at) VALUES(?,?,?,?,'pending',?,?)", user, id, name, sum, now, now)
		if err == nil {
			o, err = s.lookup(user, id)
		}
	}
	if err != nil {
		return nil, err
	}
	if o.Status == fileapi.Expired {
		return nil, ErrExpired
	}
	if o.Type == fileapi.Upload && o.Name == name && o.Status == fileapi.Pending && (o.Digest == "" || o.Digest == sum) {
		if _, err = s.db.Exec("UPDATE operations SET digest=?,updated_at=? WHERE login=? AND id=?", sum, s.now().UnixNano(), user, id); err != nil {
			return nil, err
		}
		o.Digest = sum
	}
	if o.Type != fileapi.Upload || o.Name != name || o.Digest != sum || o.Status == fileapi.Cancelled {
		return nil, ErrConflict
	}
	if o.Status == fileapi.Pending {
		if err = s.reconcile(user, o); err != nil {
			return nil, err
		}
	}
	if err = s.root.MkdirAll("files/"+user, 0700); err != nil {
		return nil, err
	}
	if err = s.syncDir("files"); err != nil {
		return nil, err
	}
	f, err := s.root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	key := user + "/" + id
	if s.active[key] == nil {
		s.active[key] = map[string]*atomic.Bool{}
	}
	s.active[key][temp] = stop
	return f, nil
}
func (s *Store) Upload(user, id, name, sum string, body io.Reader) (o fileapi.Operation, err error) {
	dir := "files/" + user
	temp := dir + "/.body-" + randomToken()
	var stop atomic.Bool
	f, err := s.beginUpload(user, id, name, sum, temp, &stop)
	if err != nil {
		return o, err
	}
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		key := user + "/" + id
		delete(s.active[key], temp)
		if len(s.active[key]) == 0 {
			delete(s.active, key)
			if e := s.touch(user, id); e != nil {
				err = errors.Join(err, e)
			}
		}
		s.root.Remove(temp)
	}()
	h := sha256.New()
	n, err := io.Copy(uploadWriter{io.MultiWriter(f, h), &stop}, body)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return o, err
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return o, ErrConflict
	}
	if n == 0 {
		return o, ErrEmpty
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o, err = s.lookup(user, id)
	if err != nil {
		return o, err
	}
	if o.Status == fileapi.Completed {
		return o, nil
	}
	if o.Status != fileapi.Pending {
		return o, ErrConflict
	}
	if err = s.reconcile(user, o); err != nil {
		return o, err
	}
	o, err = s.lookup(user, id)
	if err != nil || o.Status == fileapi.Completed {
		return o, err
	}
	stage := witness(user, id)
	if err = s.root.Rename(temp, stage); err != nil {
		return o, err
	}
	if err = s.syncDir(dir); err != nil {
		return o, err
	}
	if err = s.root.Link(stage, dir+"/"+name); err != nil {
		s.root.Remove(stage)
		if errors.Is(err, fs.ErrExist) {
			return o, ErrConflict
		}
		return o, err
	}
	if err = s.complete(user, o, n); err != nil {
		return o, err
	}
	return s.lookup(user, id)
}

type uploadWriter struct {
	io.Writer
	stop *atomic.Bool
}

func (w uploadWriter) Write(p []byte) (int, error) {
	if w.stop.Load() {
		return 0, ErrConflict
	}
	return w.Writer.Write(p)
}
