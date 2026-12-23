package filestore

import (
	"bytes"
	"context"
	"coursework/internal/domain"
	"coursework/internal/validation"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"sync"
	"sync/atomic"
	"time"

	"coursework/internal/fileapi"
)

// Compatibility aliases for existing store callers.
var (
	ErrDraining = domain.ErrDraining
	ErrName     = domain.ErrName
	ErrConflict = domain.ErrConflict
	ErrNotFound = domain.ErrNotFound
	ErrEmpty    = domain.ErrEmpty
)

func ValidLogin(login string) bool { return validation.ValidLogin(login) }
func ValidName(name string) bool   { return validation.ValidName(name) }
func ValidID(id string) bool       { return validation.ValidID(id) }

type Store struct {
	publicationTimeout time.Duration
	closed             atomic.Bool
	draining           bool // guarded by mu
	startupSequence    int64
	root               *os.Root
	db                 *sql.DB
	databaseLock       *sql.Conn
	databaseLost       chan struct{}
	stopDatabaseWatch  context.CancelFunc
	lockPool           *sql.DB
	lock               *os.File
	box                cipher.AEAD
	mu                 sync.Mutex
	now                func() time.Time
	downloads          map[string]map[*os.File]bool
	active             map[string]map[string]*atomic.Bool
	stop               chan struct{}
	wg                 sync.WaitGroup
}

const DefaultPublicationTimeout = 24 * time.Hour

func Open(ctx context.Context, directory string, timeout time.Duration, cfg DatabaseConfig) (*Store, error) {
	if timeout <= 0 {
		return nil, errors.New("publication timeout must be positive")
	}
	if err := os.MkdirAll(directory, 0700); err != nil {
		return nil, &startupError{stage: "prepare storage directory", cause: err}
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, &startupError{stage: "open storage directory", cause: err}
	}
	s := &Store{root: root, publicationTimeout: timeout, now: time.Now, downloads: make(map[string]map[*os.File]bool), active: make(map[string]map[string]*atomic.Bool), stop: make(chan struct{}), databaseLost: make(chan struct{})}
	if err := s.init(ctx, cfg); err != nil {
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
	// Keep the file mtime for files without a matching upload or newer than
	// the last recorded upload.
	names := make(map[string]struct{}, len(files))
	for _, file := range files {
		names[path.Base(file.Path)] = struct{}{}
	}
	metadata, err := s.journal().LatestUploads(login, names)
	if err != nil {
		return nil, err
	}
	for i, file := range files {
		latest, found := metadata[path.Base(file.Path)]
		if found && latest.Size == file.Size && latest.AddedAt >= file.AddedAt {
			files[i].AddedAt = latest.AddedAt
		}
	}
	return files, nil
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
