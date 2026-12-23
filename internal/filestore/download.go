package filestore

import (
	"coursework/internal/fileapi"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
)

// The container tag commits to the random IV and all ciphertext. Pin that tag
// and the size so a retry never silently follows a replacement by name.
func sourceVersion(f *os.File) (string, int64, error) {
	info, e := f.Stat()
	if e != nil {
		return "", 0, e
	}
	n := info.Size()
	buf := make([]byte, min(n, sha256.Size))
	if _, e = f.ReadAt(buf, n-int64(len(buf))); e != nil {
		return "", 0, e
	}
	return hex.EncodeToString(buf), n, nil
}
func (s *Store) RegisterDownload(user, id, name string) error {
	if !ValidLogin(user) || !ValidID(id) || !ValidName(name) {
		return ErrName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o, e := s.lookup(user, id)
	if e == nil {
		if o.Status == fileapi.Expired {
			return ErrExpired
		}
		if o.Type != fileapi.Download || o.Name != name || o.Status == fileapi.Cancelled {
			return ErrConflict
		}
		return s.touch(user, id)
	}
	if !errors.Is(e, ErrNotFound) {
		return e
	}
	if s.draining {
		return ErrDraining
	}
	f, e := s.OpenFile(user, name)
	if e != nil {
		return e
	}
	defer f.Close()
	version, n, e := sourceVersion(f)
	if e != nil {
		return e
	}
	now := s.now().UnixNano()
	return s.journal().InsertDownload(user, id, name, version, n, now)
}

// A tracked stream holds the operation active until its handler exits.
type DownloadStream struct {
	*os.File
	store    *Store
	user, id string
}

func (d *DownloadStream) Close() error {
	if d.id == "" {
		return d.File.Close()
	}
	s := d.store
	s.mu.Lock()
	defer s.mu.Unlock()
	key := d.user + "/" + d.id
	err := d.File.Close()
	if s.downloads[key][d.File] {
		delete(s.downloads[key], d.File)
		if len(s.downloads[key]) == 0 {
			delete(s.downloads, key)
			err = errors.Join(err, s.touch(d.user, d.id))
		}
	}
	return err
}
func (s *Store) OpenDownload(user, id, name string) (*DownloadStream, error) {
	if id == "" {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.draining {
			return nil, ErrDraining
		}
		f, e := s.OpenFile(user, name)
		if e != nil {
			return nil, e
		}
		return &DownloadStream{File: f}, nil
	}
	if !ValidID(id) {
		return nil, ErrName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	o, e := s.lookup(user, id)
	if e != nil {
		return nil, e
	}
	if o.Status == fileapi.Expired {
		return nil, ErrExpired
	}
	if o.Type != fileapi.Download || o.Name != name || o.Status != fileapi.Pending {
		return nil, ErrConflict
	}
	f, e := s.OpenFile(user, name)
	if e != nil {
		return nil, e
	}
	version, n, e := sourceVersion(f)
	var match bool
	if e == nil {
		match, e = s.journal().DownloadMatches(user, id, version)
	}
	if e == nil && (!match || n != o.Size) {
		e = ErrConflict
	}
	if e != nil {
		f.Close()
		return nil, e
	}
	if e = s.touch(user, id); e != nil {
		f.Close()
		return nil, e
	}
	key := user + "/" + id
	if s.downloads[key] == nil {
		s.downloads[key] = map[*os.File]bool{}
	}
	s.downloads[key][f] = true
	return &DownloadStream{File: f, store: s, user: user, id: id}, nil
}

// A short publication claim serializes cancellation with the client's
// local link. Only the claimant can finish or release it after a crash.
func (s *Store) PublishDownload(user, id, action, ticket, sum string) (fileapi.Operation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ValidID(id) || !ValidID(ticket) || !validDigest(sum) {
		return fileapi.Operation{}, ErrName
	}
	o, e := s.lookup(user, id)
	if e != nil {
		return o, e
	}
	if o.Type != fileapi.Download || o.Digest != "" && o.Digest != sum {
		return o, ErrConflict
	}
	if o.Status != fileapi.Pending && o.Status != fileapi.PublicationUnknown {
		return o, nil
	}
	claim, e := s.journal().Claim(user, id)
	if e != nil {
		return o, e
	}
	if claim != "" && claim != ticket {
		return o, ErrConflict
	}
	previous, previousClaim := o.Status, claim
	switch action {
	case "prepare":
		if claim != "" {
			return o, nil
		}
		claim = ticket
	case "complete":
		if claim == "" {
			return o, ErrConflict
		}
		o.Status = fileapi.Completed
		claim = ""
	case "release":
		claim = ""
		o.Status = fileapi.Pending
	default:
		return o, ErrName
	}
	e = s.journal().SavePublication(user, id, claim, o.Status, sum, previousClaim, previous, s.now().UnixNano())
	if e != nil {
		return o, e
	}
	if previous != o.Status {
		s.transition(id, o.Status)
	}
	return s.lookup(user, id)
}
