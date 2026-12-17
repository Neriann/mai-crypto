package filestore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

const schemaVersion = 4

//go:embed init.sql
var schema string

func (s *Store) Close() error {
	if !s.closed.CompareAndSwap(false, true) {
		return nil
	}
	close(s.stop)
	s.wg.Wait()
	var err error
	if s.db != nil {
		err = s.db.Close()
	}
	if s.lock != nil {
		err = errors.Join(err, s.lock.Close())
	}
	return errors.Join(err, s.root.Close())
}

func (s *Store) syncDir(dir string) error {
	f, e := s.root.Open(dir)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func (s *Store) checkFreshLayout() error {
	if _, err := s.root.Lstat("accounts"); err == nil {
		return errors.New("legacy accounts directory; start the server with a fresh -data directory")
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	files, err := fs.ReadDir(s.root.FS(), "files")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(files) != 0 {
		return errors.New("file storage already populated; start the server with a fresh -data directory")
	}
	return nil
}

func (s *Store) init(dir string) error {
	var err error
	s.lock, err = s.root.OpenFile(".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	if err = syscall.Flock(int(s.lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if _, err = s.root.Lstat("state.db"); errors.Is(err, fs.ErrNotExist) {
		if err = s.checkFreshLayout(); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	dbFile, err := s.root.OpenFile("state.db", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	if err = errors.Join(dbFile.Chmod(0600), dbFile.Close()); err != nil {
		return err
	}
	u := url.URL{Scheme: "file", Path: filepath.Join(abs, "state.db")}
	s.db, err = sql.Open("sqlite3", u.String()+"?_foreign_keys=on&_synchronous=FULL&_secure_delete=on&_txlock=immediate")
	if err != nil {
		return err
	}
	s.db.SetMaxOpenConns(1)
	if err = s.initSchema(); err != nil {
		return err
	}
	// Operation history is retained. SQLite assigns each new row a higher
	// rowid, even when the wall clock moves backwards.
	if err = s.db.QueryRow("SELECT COALESCE(MAX(rowid),0) FROM operations").Scan(&s.startupRowID); err != nil {
		return err
	}
	if err = s.root.MkdirAll("files", 0700); err != nil {
		return err
	}
	if err = s.recoverFiles(); err != nil {
		return err
	}
	if err = s.expirePending(); err != nil {
		return err
	}
	s.wg.Go(s.expiryLoop)
	if err = s.purge(); err != nil {
		return err
	}
	s.wg.Go(func() {
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-tick.C:
				_ = s.purge()
			}
		}
	})
	return nil
}
func (s *Store) purge() error {
	_, err := s.db.Exec("UPDATE refresh_tokens SET pair=NULL WHERE pair IS NOT NULL AND until_ns<=?", time.Now().UnixNano())
	return err
}
func (s *Store) initSchema() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version != 0 && version != schemaVersion {
		return fmt.Errorf("unsupported database schema %d; start the server with a fresh -data directory (existing data was not reset)", version)
	}
	if version == 0 {
		var objects int
		if err = tx.QueryRow("SELECT count(*) FROM sqlite_schema").Scan(&objects); err != nil {
			return err
		}
		if objects != 0 {
			return errors.New("unrecognized database; start the server with a fresh -data directory")
		}
		if err = s.checkFreshLayout(); err != nil {
			return err
		}
	}
	key, err := s.root.ReadFile("rotation.key")
	if version == 0 && errors.Is(err, fs.ErrNotExist) {
		key = make([]byte, 32)
		rand.Read(key)
		f, e := s.root.OpenFile("rotation.key", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		_, e = f.Write(key)
		if e = errors.Join(e, f.Sync(), f.Close()); e != nil {
			return e
		}
	} else if err != nil {
		return err
	}
	info, err := s.root.Lstat("rotation.key")
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || len(key) != 32 {
		return errors.New("invalid or insecure rotation.key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	s.box, err = cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return err
	}
	check := sha256.Sum256(key)
	if version == 0 {
		if _, err = tx.Exec(schema); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO protection VALUES(?)", check[:]); err != nil {
			return err
		}
	} else {
		var expected []byte
		if err = tx.QueryRow("SELECT checksum FROM protection").Scan(&expected); err != nil {
			return err
		}
		if !bytes.Equal(expected, check[:]) {
			return errors.New("rotation.key mismatch")
		}
	}
	if err = s.syncDir("."); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Store) SaveAccount(login string, data []byte) error {
	if !ValidLogin(login) {
		return ErrName
	}
	res, err := s.db.Exec("INSERT INTO users VALUES(?,?) ON CONFLICT(login) DO NOTHING", login, data)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrConflict
	}
	return nil
}
func (s *Store) Account(login string) ([]byte, error) {
	if !ValidLogin(login) {
		return nil, ErrName
	}
	var data []byte
	err := s.db.QueryRow("SELECT record FROM users WHERE login=?", login).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fs.ErrNotExist
	}
	return data, err
}
