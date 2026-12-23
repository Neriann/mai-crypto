package fileclient

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
)

var ErrAccountKeyMissing = errors.New("ключ аккаунта отсутствует. Выполните key-sync или key-init на первом клиенте")

type KeyStorage struct{ dir string }

func (s KeyStorage) path(origin, login string) string {
	id := sha256.Sum256([]byte(origin + "\x00" + login))
	return filepath.Join(s.dir, fmt.Sprintf("account-key-%x", id))
}

func (s KeyStorage) load(origin, login string) ([]byte, error) {
	f, err := os.OpenFile(s.path(origin, login), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrAccountKeyMissing
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != fileapi.AccountKeySize {
		return nil, errors.New("недопустимый формат или права файла ключа аккаунта")
	}
	key := make([]byte, fileapi.AccountKeySize)
	if _, err := io.ReadFull(f, key); err != nil {
		clear(key)
		return nil, err
	}
	return key, nil
}

// save publishes a durable file without replacing an existing key.
func (s KeyStorage) save(origin, login string, key []byte) error {
	if len(key) != fileapi.AccountKeySize {
		return errors.New("invalid account key length")
	}
	lock, err := registry(s.dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	f, err := os.CreateTemp(s.dir, ".account-key-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(key)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Link(f.Name(), s.path(origin, login)); err != nil {
		return err
	}
	if err := os.Remove(f.Name()); err != nil {
		return err
	}
	return syncDirectory(s.dir)
}

func (c *Client) keyLogin(token string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.sessions[token]; s != nil {
		return s.user, nil
	}
	return "", domain.ErrUnauthorized
}

func (c *Client) accountKey(token string) ([]byte, error) {
	login, err := c.keyLogin(token)
	if err != nil {
		return nil, err
	}
	return (KeyStorage{c.state}).load(c.base, login)
}

func (c *Client) AccountKeyStatus(token string) error {
	key, err := c.accountKey(token)
	clear(key)
	return err
}

func (c *Client) InitAccountKey(token string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessions[token]
	if s == nil {
		return domain.ErrUnauthorized
	}
	var key [fileapi.AccountKeySize]byte
	defer clear(key[:])
	if _, err := rand.Read(key[:]); err != nil {
		return err
	}
	if err := (KeyStorage{c.state}).save(c.base, s.user, key[:]); errors.Is(err, os.ErrExist) {
		return errors.New("ключ аккаунта уже существует")
	} else {
		return err
	}
}
