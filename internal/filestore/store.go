package filestore

import (
	"bytes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"coursework/internal/fileapi"
)

var (
	ErrName     = errors.New("invalid login or file name")
	ErrConflict = errors.New("already exists")
	ErrNotFound = errors.New("file not found")
	ErrEmpty    = errors.New("empty file body")
)

var (
	loginPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	namePattern  = regexp.MustCompile(`^[\p{L}\p{N}_-][\p{L}\p{N}_. -]*$`)
)

func ValidLogin(login string) bool { return loginPattern.MatchString(login) }

func ValidName(name string) bool {
	return len(name) <= 200 && namePattern.MatchString(name)
}

type Store struct {
	closed    atomic.Bool
	root      *os.Root
	db        *sql.DB
	lock      *os.File
	box       cipher.AEAD
	mu        sync.Mutex
	now       func() time.Time
	downloads map[string]map[*os.File]bool
	active    map[string]map[string]*atomic.Bool
	stop      chan struct{}
	wg        sync.WaitGroup
}

func Open(directory string) (*Store, error) {
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"accounts", "files"} {
		if err := root.MkdirAll(name, 0700); err != nil {
			root.Close()
			return nil, err
		}
	}
	s := &Store{root: root, now: time.Now, downloads: make(map[string]map[*os.File]bool), active: make(map[string]map[string]*atomic.Bool), stop: make(chan struct{})}
	if err := s.init(directory); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Save(login, name string, data []byte) error {
	return s.SaveReader(login, name, bytes.NewReader(data))
}

func (s *Store) SaveReader(login, name string, data io.Reader) error {
	if !ValidLogin(login) || !ValidName(name) {
		return ErrName
	}
	dir := path.Join("files", login)
	if err := s.root.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return s.createReader(dir, name, data)
}

func (s *Store) createReader(dir, name string, data io.Reader) error {
	// Fail before copying a large body. Link below repeats the check atomically.
	if _, err := s.root.Lstat(path.Join(dir, name)); err == nil {
		return ErrConflict
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	random := make([]byte, 16)
	rand.Read(random)
	temp := path.Join(dir, ".tmp-"+hex.EncodeToString(random))
	out, err := s.root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer s.root.Remove(temp)
	n, writeErr := io.CopyBuffer(out, data, make([]byte, 64*1024))
	if writeErr == nil && n == 0 {
		writeErr = ErrEmpty
	}
	closeErr := out.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	if err := s.root.Link(temp, path.Join(dir, name)); errors.Is(err, fs.ErrExist) {
		return ErrConflict
	} else {
		return err
	}
}

func (s *Store) List(login string) ([]fileapi.File, error) {
	if !ValidLogin(login) {
		return nil, ErrName
	}
	dir := path.Join("files", login)
	entries, err := fs.ReadDir(s.root.FS(), dir)
	files := make([]fileapi.File, 0, len(entries))
	if errors.Is(err, fs.ErrNotExist) {
		return files, nil
	}
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if !ValidName(entry.Name()) || !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		files = append(files, fileapi.File{Path: "/" + path.Join(dir, entry.Name()), Size: info.Size(), AddedAt: info.ModTime().UnixNano()})
	}
	if len(files) == 0 {
		return files, nil
	}
	// Legacy rows were assigned identical timestamps at migration. Keep the
	// file mtime for these and for files newer than the last recorded upload.
	rows, err := s.db.Query(`SELECT name,size,MAX(updated_at) FROM operations
 WHERE login=? AND kind='upload' AND status='completed' AND updated_at>created_at GROUP BY name`, login)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byName := make(map[string]*fileapi.File, len(files))
	for i := range files {
		byName[path.Base(files[i].Path)] = &files[i]
	}
	for rows.Next() {
		var name string
		var size, added int64
		if err = rows.Scan(&name, &size, &added); err != nil {
			return nil, err
		}
		if f := byName[name]; f != nil && f.Size == size && added >= f.AddedAt {
			f.AddedAt = added
		}
	}
	return files, rows.Err()
}

func (s *Store) OpenFile(login, name string) (*os.File, error) {
	if !ValidLogin(login) || !ValidName(name) {
		return nil, ErrName
	}
	file, err := s.root.Open(path.Join("files", login, name))
	return file, missing(err)
}

func (s *Store) Delete(login, name string) error {
	if !ValidLogin(login) || !ValidName(name) {
		return ErrName
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.reconcileName(login, name); err != nil {
		return err
	}
	return missing(s.root.Remove(path.Join("files", login, name)))
}

func missing(err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	}
	return err
}
