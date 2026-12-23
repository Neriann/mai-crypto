package filestore

import (
	"context"
	"coursework/internal/fileapi"
	"coursework/internal/server/repository/postgres"
	"coursework/internal/server/storage"
	"crypto/sha256"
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

var validDigest = regexp.MustCompile("^[0-9a-f]{64}$").MatchString

func (s *Store) journal() postgres.Operations { return postgres.Operations{DB: s.db} }

func (s *Store) lookup(user, id string) (fileapi.Operation, error) {
	o, claim, err := s.journal().Lookup(user, id)
	if err != nil {
		return o, err
	}
	return s.expire(user, o, claim)
}

func (s *Store) Operations(user string) ([]fileapi.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.journal().List(user)
	if err != nil {
		return list, err
	}
	cutoff := s.now().Add(-min(pendingTTL, s.publicationTimeout)).UnixNano()
	for i, o := range list {
		if o.Status == fileapi.Pending && o.UpdatedAt <= cutoff {
			list[i], err = s.lookup(user, o.ID)
			if err != nil {
				return nil, err
			}
		}
	}
	return list, nil
}
func witness(user, id string) string { return "files/" + user + "/.op-" + id }
func (s *Store) complete(user string, o fileapi.Operation, n int64) error {
	if err := s.syncDir("files/" + user); err != nil {
		return err
	}
	if err := s.journal().CompleteUpload(user, o.ID, n, s.now().UnixNano()); err != nil {
		return err
	}
	s.transition(o.ID, fileapi.Completed)
	return s.root.Remove(witness(user, o.ID))
}

// Keep the durable staging link until PostgreSQL has committed. Equal bytes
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
	list, err := s.journal().PendingUploads(user, name)
	if err != nil {
		return err
	}
	for _, o := range list {
		if err = s.reconcile(user, o); err != nil {
			return err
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
			name := v.Name()
			if strings.HasPrefix(name, ".body-") || strings.HasPrefix(name, ".op-") {
				if e = s.root.Remove(dir + "/" + name); e != nil {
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
		err = s.journal().InsertCancellation(user, id, kind, now)
		if err != nil {
			return o, err
		}
		s.transition(id, fileapi.Cancelled)
		return s.lookup(user, id)
	}
	if err == nil && cancel && o.Status == fileapi.PublicationUnknown {
		return o, ErrConflict
	}
	if err != nil || o.Status != fileapi.Pending {
		return o, err
	}
	if o.Type == fileapi.Download {
		if cancel {
			changed, e := s.journal().UpdatePending(user, id, fileapi.Cancelled, s.now().UnixNano(), true)
			if e != nil {
				return o, e
			}
			if !changed {
				return o, ErrConflict
			}
			s.transition(id, fileapi.Cancelled)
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
		changed, err := s.journal().UpdatePending(user, id, fileapi.Cancelled, s.now().UnixNano(), false)
		if err != nil {
			return o, err
		}
		if changed {
			s.transition(id, fileapi.Cancelled)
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
		pending, err := s.journal().PendingSince(ctx, s.startupSequence)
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
	return s.journal().InsertUpload(user, id, name, "", now)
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
		err = s.journal().InsertUpload(user, id, name, sum, now)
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
		if err = s.journal().BindDigest(user, id, sum, s.now().UnixNano()); err != nil {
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
	if err = storage.Stage(s.root, dir, temp, stage); err != nil {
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
