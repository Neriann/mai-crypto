package fileclient

import (
	"context"
	"coursework/internal/fileapi"
	"coursework/internal/filestore"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func (c *Client) folder(token string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var user string
	if s := c.sessions[token]; s != nil {
		user = s.user
	}
	return filepath.Join(c.state, fmt.Sprintf("%x", sha256.Sum256([]byte(c.base+"\x00"+user))))
}
func (c *Client) Local(token string) ([]string, error) {
	entries, e := os.ReadDir(c.folder(token))
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	var ids []string
	for _, entry := range entries {
		if filestore.ValidID(entry.Name()) {
			ids = append(ids, entry.Name())
		}
	}
	return ids, e
}
func (c *Client) Operations(ctx context.Context, token string) ([]fileapi.Operation, error) {
	b, e := c.request(ctx, "GET", fileapi.Operations, token, "", nil, 200)
	if e != nil {
		return nil, e
	}
	var list []fileapi.Operation
	e = json.Unmarshal(b, &list)
	return list, e
}
func (c *Client) Operation(ctx context.Context, token, id string, cancel bool) (o fileapi.Operation, err error) {
	if !filestore.ValidID(id) {
		return o, filestore.ErrName
	}
	route := fileapi.Operations + "/" + id
	method := "GET"
	if cancel {
		method = "POST"
		route += "/cancel"
	}
	b, e := c.request(ctx, method, route, token, "", nil, 200)
	if e != nil {
		return o, e
	}
	if e = json.Unmarshal(b, &o); e != nil || o.ID != id {
		return o, errors.New("invalid operation response")
	}
	switch o.Status {
	case fileapi.Completed, fileapi.Cancelled:
		c.finish(token, id)
	case fileapi.Pending:
		if cancel {
			return o, errors.New("cancellation not confirmed")
		}
	default:
		return o, errors.New("invalid operation status")
	}
	return o, nil
}
func (c *Client) finish(token, id string) {
	dir := c.folder(token)
	os.Remove(filepath.Join(dir, id))
	os.Remove(filepath.Join(dir, id+".bin"))
}
func (c *Client) prepare(ctx context.Context, token, name string, write func(io.Writer) error) error {
	dir := c.folder(token)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := syncDirectory(c.state); err != nil {
		return err
	}
	id := newID()
	path := filepath.Join(dir, id)
	f, e := os.OpenFile(path+".bin", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	ready := false
	defer func() {
		if !ready {
			c.finish(token, id)
			os.Remove(path + ".tmp")
		}
	}()
	h := sha256.New()
	e = write(io.MultiWriter(f, h))
	if e = errors.Join(e, f.Sync(), f.Close()); e != nil {
		return e
	}
	info, e := os.Stat(path + ".bin")
	if e != nil {
		return e
	}
	o := fileapi.Operation{ID: id, Name: name, Digest: hex.EncodeToString(h.Sum(nil)), Size: info.Size()}
	meta, e := os.OpenFile(path+".tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	if e = errors.Join(json.NewEncoder(meta).Encode(o), meta.Sync(), meta.Close()); e != nil {
		return e
	}
	if e = os.Rename(path+".tmp", path); e != nil {
		return e
	}
	if e = syncDirectory(dir); e != nil {
		return e
	}
	ready = true
	return c.transfer(ctx, token, o, false)
}
func (c *Client) Resume(ctx context.Context, token, id string) error {
	if !filestore.ValidID(id) {
		return filestore.ErrName
	}
	b, e := os.ReadFile(filepath.Join(c.folder(token), id))
	if e != nil {
		return e
	}
	var o fileapi.Operation
	if e = json.Unmarshal(b, &o); e != nil || o.ID != id {
		return errors.New("invalid local record")
	}
	return c.transfer(ctx, token, o, true)
}
func (c *Client) Active(token string) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var list []string
	if s := c.sessions[token]; s != nil {
		for id := range s.active {
			list = append(list, id)
		}
	}
	return list
}
func (c *Client) transfer(ctx context.Context, token string, o fileapi.Operation, probe bool) (err error) {
	if p, _ := ctx.Value(progressKey{}).(*Progress); p != nil {
		p.operation.Store(&o)
	}
	route, e := fileRoute(o.Name)
	if e != nil {
		return e
	}
	c.mu.Lock()
	s := c.sessions[token]
	if s != nil {
		s.active[o.ID] = true
	}
	c.mu.Unlock()
	defer func() {
		if s != nil && ctx.Err() == nil {
			c.mu.Lock()
			delete(s.active, o.ID)
			c.mu.Unlock()
		}
		if err != nil {
			err = fmt.Errorf("operation_id=%s: %w", o.ID, err)
		}
	}()
	f, e := os.Open(filepath.Join(c.folder(token), o.ID+".bin"))
	if e != nil {
		return e
	}
	defer f.Close()
	var last error
	for i := 0; ; i++ {
		if probe {
			remote, e := c.Operation(ctx, token, o.ID, false)
			var resp *ResponseError
			if e != nil {
				if !errors.As(e, &resp) || resp.Status != 404 {
					return fmt.Errorf("результат неизвестен: %w", e)
				}
			} else {
				if remote.Status == fileapi.Cancelled {
					return ErrCancelled
				}
				if remote.Name != o.Name || remote.Digest != o.Digest {
					return filestore.ErrConflict
				}
				if remote.Status == fileapi.Completed {
					return nil
				}
			}
		}
		if i == 3 {
			return fmt.Errorf("загрузка не подтверждена: %w", last)
		}
		if i > 0 {
			if e = pause(ctx, i-1); e != nil {
				return e
			}
		}
		resp, e := c.send(ctx, "PUT", route, token, "application/octet-stream", func() io.Reader {
			return &countedReader{io.NewSectionReader(f, 0, o.Size), startPhase(ctx, Send, o.Size)}
		}, 201, &o)
		if e == nil {
			var result fileapi.Operation
			e = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&result)
			resp.Body.Close()
			if e == nil && result.ID == o.ID && result.Digest == o.Digest && result.Name == o.Name && result.Status == fileapi.Completed {
				c.finish(token, o.ID)
				return nil
			}
			e = io.ErrUnexpectedEOF
		}
		if !transient(e) {
			return e
		}
		last = e
		probe = true
	}
}

var ErrCancelled = errors.New("cancelled")
