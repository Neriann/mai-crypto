package fileclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"coursework/internal/fileapi"
	"coursework/internal/filestore"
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
func (c *Client) Operation(ctx context.Context, token, id string, cancel bool) (fileapi.Operation, error) {
	o, err := c.lookupOperation(ctx, token, id, cancel)
	if err == nil && (o.Status == fileapi.Completed || o.Status == fileapi.Cancelled) {
		c.finish(token, id)
	}
	return o, err
}

func (c *Client) lookupOperation(ctx context.Context, token, id string, cancel bool) (o fileapi.Operation, err error) {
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
	c.mu.Lock()
	if s := c.sessions[token]; s != nil {
		delete(s.active, id)
	}
	c.mu.Unlock()
	dir := c.folder(token)
	lock, e := registry(c.state)
	if e != nil {
		return
	}
	defer lock.Close()
	os.Remove(filepath.Join(dir, id))
	os.Remove(filepath.Join(dir, id+".bin"))
	os.Remove(filepath.Join(dir, id+".tmp"))
	_ = syncDirectory(dir)
}

// An empty digest denotes a durable intent, never a resumable partial file.
// Serialize replacement with status/cancel in other client processes.
func (c *Client) record(path string, o fileapi.Operation) error {
	lock, e := registry(c.state)
	if e != nil {
		return e
	}
	defer lock.Close()
	if o.Digest != "" {
		if _, e = os.Stat(path); errors.Is(e, os.ErrNotExist) {
			return ErrCancelled
		} else if e != nil {
			return e
		}
	}
	f, e := os.OpenFile(path+".tmp", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer os.Remove(path + ".tmp")
	if e = errors.Join(json.NewEncoder(f).Encode(o), f.Sync(), f.Close()); e != nil {
		return e
	}
	if e = os.Rename(path+".tmp", path); e != nil {
		return e
	}
	return syncDirectory(filepath.Dir(path))
}
func (c *Client) registerUpload(ctx context.Context, token string, o fileapi.Operation) error {
	data, e := json.Marshal(fileapi.UploadIntent{ID: o.ID, Name: o.Name})
	if e != nil {
		return e
	}
	for attempt := 0; ; attempt++ {
		if e := ctx.Err(); e != nil {
			return e
		}
		_, err := c.request(ctx, "POST", fileapi.Operations, token, "application/json", data, 204)
		if !transient(err) {
			return err
		}
		// A lost registration response may already have committed pending.
		remote, probe := c.Operation(ctx, token, o.ID, false)
		if probe != nil {
			var resp *ResponseError
			if errors.As(probe, &resp) && resp.Status == 404 {
				if attempt == 2 {
					return err
				}
				if e := pause(ctx, attempt); e != nil {
					return e
				}
				continue
			}
			return fmt.Errorf("результат регистрации неизвестен: %w", probe)
		}
		if remote.Status == fileapi.Cancelled {
			return ErrCancelled
		}
		if remote.Name != o.Name || remote.Status != fileapi.Pending || remote.Digest != "" {
			return filestore.ErrConflict
		}
		return nil
	}
}

func (c *Client) prepare(ctx context.Context, token, name string, write func(io.Writer) error) (err error) {
	dir := c.folder(token)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err = syncDirectory(c.state); err != nil {
		return err
	}
	o := fileapi.Operation{ID: newID(), Name: name, Status: fileapi.Pending}
	path := filepath.Join(dir, o.ID)
	if err = c.record(path, o); err != nil {
		return err
	}
	defer c.track(ctx, token, o)(&err)
	startPhase(ctx, "Регистрация", 0)
	if err = c.registerUpload(ctx, token, o); err != nil {
		var response *ResponseError
		if errors.As(err, &response) && response.Status == 409 {
			c.finish(token, o.ID)
		}
		return err
	}
	if err = c.seal(path, &o, write); err != nil {
		return err
	}
	// Both the ID and the original ciphertext survive failure of this HEAD.
	route, err := fileRoute(name)
	if err != nil {
		return err
	}
	startPhase(ctx, "Проверка имени", 0)
	if err = c.checkUpload(ctx, token, route); err != nil {
		return fmt.Errorf("контейнер сохранён, проверьте status или повторите resume: %w", err)
	}
	return c.transfer(ctx, token, o, false)
}
func (c *Client) seal(path string, o *fileapi.Operation, write func(io.Writer) error) error {
	f, e := os.OpenFile(path+".bin", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	h := sha256.New()
	e = write(io.MultiWriter(f, h))
	info, statErr := f.Stat()
	if e = errors.Join(e, statErr, f.Sync(), f.Close()); e != nil {
		os.Remove(path + ".bin")
		return e
	}
	o.Digest = hex.EncodeToString(h.Sum(nil))
	o.Size = info.Size()
	if e = c.record(path, *o); errors.Is(e, ErrCancelled) {
		os.Remove(path + ".bin")
	}
	return e
}
func (c *Client) Resume(ctx context.Context, token, id string) (err error) {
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
	if o.Digest == "" {
		return errors.New("контейнер ещё не готов. Если шифрование прервано, отмените ID через cancel и начните новый upload")
	}
	defer c.track(ctx, token, o)(&err)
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
func (c *Client) track(ctx context.Context, token string, o fileapi.Operation) func(*error) {
	if p, _ := ctx.Value(progressKey{}).(*Progress); p != nil {
		p.operation.Store(&o)
	}
	c.mu.Lock()
	s := c.sessions[token]
	if s != nil {
		s.active[o.ID] = true
	}
	c.mu.Unlock()
	return func(err *error) {
		if s != nil && ctx.Err() == nil {
			c.mu.Lock()
			delete(s.active, o.ID)
			c.mu.Unlock()
		}
		if *err != nil {
			*err = fmt.Errorf("operation_id=%s: %w", o.ID, *err)
		}
	}
}
func (c *Client) transfer(ctx context.Context, token string, o fileapi.Operation, probe bool) (err error) {
	route, e := fileRoute(o.Name)
	if e != nil {
		return e
	}
	f, e := os.Open(filepath.Join(c.folder(token), o.ID+".bin"))
	if e != nil {
		return e
	}
	defer f.Close()
	var last error
	for i := 0; ; i++ {
		if probe {
			remote, e := c.lookupOperation(ctx, token, o.ID, false)
			var resp *ResponseError
			if e != nil {
				if !errors.As(e, &resp) || resp.Status != 404 {
					return fmt.Errorf("результат неизвестен: %w", e)
				}
			} else {
				if remote.Status == fileapi.Cancelled {
					c.finish(token, o.ID)
					return ErrCancelled
				}
				if remote.Name != o.Name || (remote.Digest != "" || remote.Status == fileapi.Completed) && remote.Digest != o.Digest {
					return filestore.ErrConflict
				}
				if remote.Status == fileapi.Completed {
					c.finish(token, o.ID)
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
