package fileclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
)

var (
	ErrAccountKeyMissing = errors.New("ключ аккаунта отсутствует. Выполните key-sync или key-init на первом клиенте")
	ErrAccountKeyExists  = errors.New("ключ аккаунта уже существует. Выполните key-sync на новом клиенте")
)

type KeyStorage struct{ dir string }

func (s KeyStorage) path(origin, login string) string {
	id := sha256.Sum256([]byte(origin + "\x00" + login))
	return filepath.Join(s.dir, fmt.Sprintf("account-key-%x", id))
}

func (s KeyStorage) load(origin, login string) ([]byte, error) {
	key, err := readPrivateKey(s.path(origin, login), fileapi.AccountKeySize)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrAccountKeyMissing
	}
	return key, err
}

func readPrivateKey(path string, size int) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != int64(size) {
		return nil, errors.New("недопустимый формат или права файла ключа аккаунта")
	}
	key := make([]byte, size)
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
	return s.publish(s.path(origin, login), key)
}

func (s KeyStorage) publish(path string, data []byte) error {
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
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil {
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

func (c *Client) InitAccountKey(ctx context.Context, token string) error {
	login, err := c.keyLogin(token)
	if err != nil {
		return err
	}
	storage := KeyStorage{c.state}
	key, err := storage.load(c.base, login)
	clear(key)
	if err == nil {
		return ErrAccountKeyExists
	}
	if !errors.Is(err, ErrAccountKeyMissing) {
		return err
	}

	pending := storage.path(c.base, login) + ".pending"
	candidate, err := storage.initCandidate(pending)
	if err != nil {
		return err
	}
	defer clear(candidate)
	msg := fileapi.AccountKeyInitialization{ID: hex.EncodeToString(candidate[:fileapi.AccountKeyInitIDSize])}
	err = c.keyJSONRequest(ctx, token, http.MethodPost, fileapi.AccountKeyInit, msg, http.StatusNoContent, nil)
	if err != nil {
		var response *ResponseError
		if errors.As(err, &response) {
			switch response.Status {
			case http.StatusConflict:
				return errors.Join(ErrAccountKeyExists, removeInitCandidate(pending))
			case http.StatusPreconditionFailed:
				return errors.Join(err, removeInitCandidate(pending))
			}
		}
		// The server may have accepted the ID even though the reply was lost.
		return err
	}
	if err := c.saveAccountKey(ctx, token, candidate[fileapi.AccountKeyInitIDSize:]); err != nil {
		return err
	}
	return removeInitCandidate(pending)
}

func (s KeyStorage) initCandidate(path string) ([]byte, error) {
	const size = fileapi.AccountKeyInitIDSize + fileapi.AccountKeySize
	if data, err := readPrivateKey(path, size); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			if err = syncDirectory(s.dir); err != nil {
				clear(data)
				return nil, err
			}
		}
		return data, err
	}
	var candidate [size]byte
	defer clear(candidate[:])
	if _, err := rand.Read(candidate[:]); err != nil {
		return nil, err
	}
	// A second process may already have created a candidate in this MAI_STATE.
	if err := s.publish(path, candidate[:]); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := syncDirectory(s.dir); err != nil {
		return nil, err
	}
	return readPrivateKey(path, size)
}

func removeInitCandidate(path string) error {
	if err := os.Remove(path); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
