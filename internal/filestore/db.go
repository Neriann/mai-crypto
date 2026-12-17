package filestore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

const schema = `
CREATE TABLE users(login TEXT PRIMARY KEY, record BLOB NOT NULL);
CREATE TABLE sessions(id INTEGER PRIMARY KEY,login TEXT REFERENCES users(login),access BLOB UNIQUE,expires INTEGER,deadline INTEGER,revoked INTEGER DEFAULT 0);
CREATE TABLE refresh_tokens(hash BLOB PRIMARY KEY,sid INTEGER REFERENCES sessions(id),generation INTEGER,until_ns INTEGER,pair BLOB,UNIQUE(sid,generation));
CREATE UNIQUE INDEX current_refresh ON refresh_tokens(sid) WHERE until_ns IS NULL;
CREATE TABLE operations(login TEXT REFERENCES users(login),id TEXT,name TEXT,digest TEXT,status TEXT,size INTEGER DEFAULT 0,PRIMARY KEY(login,id));
CREATE INDEX pending_names ON operations(login,name) WHERE status='pending';
CREATE TABLE protection(checksum BLOB);
PRAGMA user_version=1;`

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
	if err = s.migrate(); err != nil {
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
func (s *Store) migrate() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err = tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version < 0 || version > 3 {
		return fmt.Errorf("unsupported schema %d", version)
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
		entries, e := fs.ReadDir(s.root.FS(), "accounts")
		if e != nil {
			return e
		}
		for _, entry := range entries {
			login := entry.Name()
			if strings.HasPrefix(login, ".tmp-") {
				continue
			}
			if !ValidLogin(login) || !entry.Type().IsRegular() {
				return fmt.Errorf("invalid legacy account %q", login)
			}
			record, e := s.root.ReadFile("accounts/" + login)
			if e != nil || len(record) != 48 {
				return fmt.Errorf("invalid account record %q", login)
			}
			if _, e = tx.Exec("INSERT INTO users VALUES(?,?)", login, record); e != nil {
				return e
			}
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
	if version < 2 {
		if _, err = tx.Exec(`
 ALTER TABLE operations ADD COLUMN kind TEXT NOT NULL DEFAULT 'upload' CHECK(kind IN ('upload','download'));
 ALTER TABLE operations ADD COLUMN source TEXT NOT NULL DEFAULT '';
 ALTER TABLE operations ADD COLUMN claim TEXT NOT NULL DEFAULT '';
 PRAGMA user_version=2;`); err != nil {
			return err
		}
	}
	if version < 3 {
		now := s.now().UnixNano()
		if _, err = tx.Exec(`
 ALTER TABLE operations ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0;
 ALTER TABLE operations ADD COLUMN updated_at INTEGER NOT NULL DEFAULT 0;
 UPDATE operations SET created_at=?,updated_at=?;
 CREATE INDEX pending_expiry ON operations(updated_at) WHERE status='pending' AND claim='';
 PRAGMA user_version=3;`, now, now); err != nil {
			return err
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
