package fileclient

import (
	"coursework/internal/validation"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func newID() string { b := make([]byte, 16); rand.Read(b); return hex.EncodeToString(b) }
func initState(dir string) (string, error) {
	if dir == "" {
		dir = os.Getenv("MAI_STATE")
	}
	if dir == "" {
		base, e := os.UserConfigDir()
		if e != nil {
			return "", e
		}
		dir = filepath.Join(base, "mai-files")
	}
	dir, e := filepath.Abs(dir)
	if e != nil {
		return "", e
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return "", e
	}
	info, e := os.Lstat(dir)
	if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("client state must be a private directory")
	}
	return dir, cleanup(dir)
}
func syncDirectory(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func registry(dir string) (*os.File, error) {
	lock, e := os.OpenFile(filepath.Join(dir, "registry.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); e != nil {
		lock.Close()
		return nil, e
	}
	return lock, nil
}
func cleanup(dir string) error {
	lock, e := registry(dir)
	if e != nil {
		return e
	}
	defer lock.Close()
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".account-key-") && entry.Type().IsRegular() {
			if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil {
				return err
			}
			continue
		}
		id, ok := strings.CutPrefix(entry.Name(), "task-")
		if !ok || !validation.ValidID(id) || !entry.Type().IsRegular() {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		f, e := os.Open(path)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return e
		}
		if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e == nil {
			data, err := os.ReadFile(path)
			target := string(data)
			if err == nil && filepath.IsAbs(target) && filepath.Base(target) == ".mai-"+id {
				err = removeTask(target)
			}
			if err == nil {
				os.Remove(path)
			}
		}
		f.Close()
	}
	return nil
}

// Never recurse into an unrecognized directory or remove unrelated files.
func removeTask(dir string) error {
	info, e := os.Lstat(dir)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil || !info.IsDir() {
		return errors.New("invalid download directory")
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	marker := filepath.Join(dir, ".owner")
	if len(entries) > 0 {
		data, err := os.ReadFile(marker)
		if err != nil || string(data) != filepath.Base(dir) {
			return errors.New("unrecognized workspace")
		}
	}
	for _, entry := range entries {
		if entry.Type().IsRegular() && (strings.HasPrefix(entry.Name(), "plain-") || strings.HasPrefix(entry.Name(), "cipher-")) {
			if e = os.Remove(filepath.Join(dir, entry.Name())); e != nil {
				return e
			}
		}
	}
	if len(entries) > 0 {
		if e = os.Remove(marker); e != nil {
			return e
		}
	}
	return os.Remove(dir)
}
func (c *Client) workspace(dest string) (string, func(), error) {
	parent, e := filepath.Abs(filepath.Dir(dest))
	if e != nil {
		return "", nil, e
	}
	id := newID()
	dir := filepath.Join(parent, ".mai-"+id)
	lock, e := registry(c.state)
	if e != nil {
		return "", nil, e
	}
	defer lock.Close()
	path := filepath.Join(c.state, "task-"+id)
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		return "", nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e == nil {
		_, e = f.WriteString(dir)
	}
	if e == nil {
		e = f.Sync()
	}
	if e == nil {
		e = syncDirectory(c.state)
	}
	if e == nil {
		e = os.Mkdir(dir, 0700)
	}
	if e != nil {
		os.Remove(path)
		f.Close()
		return "", nil, e
	}
	if e = os.WriteFile(filepath.Join(dir, ".owner"), []byte(filepath.Base(dir)), 0600); e != nil {
		os.Remove(dir)
		os.Remove(path)
		f.Close()
		return "", nil, e
	}
	return dir, func() {
		if removeTask(dir) == nil {
			os.Remove(path)
		}
		f.Close()
	}, nil
}
