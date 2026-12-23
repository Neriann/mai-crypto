package fileclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"syscall"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
	"coursework/internal/filecrypt"
	"coursework/internal/validation"
)

// Local only. The destination and algorithm never go to the server.
type downloadPlan struct {
	fileapi.Operation
	Destination string
	Algorithm   string
	Account     bool
}
type receipt struct {
	fileapi.Publication
	Device, Inode uint64
	PlainHash     string
	Published     bool
}

func (c *Client) DownloadFile(ctx context.Context, token, name, algorithm string, key []byte, destination string) error {
	return c.downloadFile(ctx, token, name, algorithm, key, destination, false)
}

func (c *Client) DownloadAccountFile(ctx context.Context, token, name, destination string) error {
	if err := c.AccountKeyStatus(token); err != nil {
		return err
	}
	return c.downloadFile(ctx, token, name, "", nil, destination, true)
}

func (c *Client) downloadFile(ctx context.Context, token, name, algorithm string, key []byte, destination string, account bool) error {
	if _, e := fileRoute(name); e != nil {
		return e
	}
	if e := checkDestination(destination); e != nil {
		return e
	}
	dest, e := filepath.Abs(destination)
	if e != nil {
		return e
	}
	dir := c.folder(token)
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if e = syncDirectory(c.state); e != nil {
		return e
	}
	plan := downloadPlan{Operation: fileapi.Operation{ID: newID(), Name: name, Type: fileapi.Download, Status: fileapi.Pending}, Destination: dest, Algorithm: algorithm, Account: account}
	if e = saveRecord(filepath.Join(dir, plan.ID), plan); e != nil {
		return e
	}
	return c.runDownload(ctx, token, plan, key, false)
}

// DownloadAlgorithm returns the algorithm recorded for a manual-key download.
func (c *Client) DownloadAlgorithm(token, id string) string {
	p, _ := c.localDownloadPlan(token, id)
	return p.Algorithm
}

func (c *Client) localDownloadPlan(token, id string) (downloadPlan, bool) {
	if !validation.ValidID(id) {
		return downloadPlan{}, false
	}
	path := filepath.Join(c.folder(token), id)
	var p downloadPlan
	b, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(b, &p) != nil || p.Type != fileapi.Download || p.ID != id {
		return downloadPlan{}, false
	}
	return p, true
}
func lockPlan(path string) (*os.File, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func (c *Client) stopDownload(token, id string) {
	path := filepath.Join(c.folder(token), id)
	c.mu.Lock()
	defer c.mu.Unlock()
	if stop := c.downloads[path]; stop != nil {
		stop()
	}
}

func (c *Client) runDownload(ctx context.Context, token string, p downloadPlan, key []byte, resume bool) (err error) {
	path := filepath.Join(c.folder(token), p.ID)
	lock, e := lockPlan(path)
	if e != nil {
		return e
	}
	defer lock.Close()
	defer c.track(ctx, token, p.Operation)(&err)
	ctx, stop := context.WithCancel(ctx)
	c.mu.Lock()
	c.downloads[path] = stop
	c.mu.Unlock()
	defer func() { stop(); c.mu.Lock(); delete(c.downloads, path); c.mu.Unlock() }()
	if resume {
		o, exists, e := c.resolveReceipt(ctx, token, path, p)
		if e != nil {
			return e
		}
		if !exists {
			o, e = c.lookupOperation(ctx, token, p.ID, false)
			if e != nil {
				var resp *ResponseError
				if !errors.As(e, &resp) || resp.Status != 404 {
					return e
				}
				resume = false
			}
		}
		if resume {
			if o.Type != fileapi.Download || o.Name != p.Name {
				return domain.ErrConflict
			}
			if o.Status == fileapi.Expired {
				return ErrExpired
			}
			if o.Status == fileapi.PublicationUnknown {
				return ErrPublicationUnknown
			}
			if o.Status != fileapi.Pending {
				c.finish(token, p.ID)
				if o.Status == fileapi.Cancelled {
					return ErrCancelled
				}
				return nil
			}
		}
		if len(key) == 0 && !p.Account {
			return filecrypt.ErrManualKey
		}
	}
	if e = checkDestination(p.Destination); e != nil {
		return e
	}
	if !resume {
		startPhase(ctx, "Регистрация", 0)
		if e = c.registerOperation(ctx, token, p.Operation); e != nil {
			var resp *ResponseError
			if errors.As(e, &resp) && (resp.Status == 404 || resp.Status == 409) {
				c.finish(token, p.ID)
			}
			return e
		}
	}
	route, e := fileRoute(p.Name)
	if e != nil {
		return e
	}
	// Only reception can trigger a new GET. Never fetch the file again
	// because the publication acknowledgement was lost.
	var publishErr error
	err = retry(ctx, func() error {
		dir, release, e := c.workspace(p.Destination)
		if e != nil {
			return e
		}
		defer release()
		temp := filepath.Join(dir, "plain-"+p.ID)
		r, n, e := c.receive(ctx, token, p, key, route, temp)
		if e != nil {
			return e
		}
		if phase := startPhase(ctx, Publish, 0); phase != nil {
			phase.bytes.Store(n)
		}
		publishErr = c.publish(ctx, token, path, p, temp, r)
		return nil
	})
	if err != nil {
		return err
	}
	return publishErr
}

func (c *Client) receive(ctx context.Context, token string, p downloadPlan, key []byte, route, temp string) (receipt, int64, error) {
	var r receipt
	resp, e := c.send(ctx, http.MethodGet, route, token, "", nil, http.StatusOK, &p.Operation)
	if e != nil {
		return r, 0, e
	}
	defer resp.Body.Close()
	if e = checkDestination(p.Destination); e != nil {
		return r, 0, e
	}
	out, e := os.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return r, 0, e
	}
	defer out.Close()
	wire, plain := sha256.New(), sha256.New()
	phase := startPhase(ctx, Receive, resp.ContentLength)
	src := &countedReader{io.TeeReader(resp.Body, wire), phase}
	reader, writer := contextReader{ctx, src}, contextWriter{ctx, io.MultiWriter(out, plain)}
	if p.Account {
		key, e = c.accountKey(token)
		if e != nil {
			return r, 0, e
		}
		defer clear(key)
		e = filecrypt.ReceiveAccount(key, reader, writer)
	} else {
		e = filecrypt.Receive(p.Algorithm, key, reader, writer)
	}
	if e != nil {
		return r, 0, e
	}
	if e = out.Sync(); e != nil {
		return r, 0, e
	}
	info, e := out.Stat()
	if e != nil {
		return r, 0, e
	}
	st := info.Sys().(*syscall.Stat_t)
	r.Device, r.Inode = uint64(st.Dev), st.Ino
	r.PlainHash = hex.EncodeToString(plain.Sum(nil))
	r.Ticket = newID()
	r.Digest = hex.EncodeToString(wire.Sum(nil))
	return r, info.Size(), out.Close()
}
func (c *Client) publication(ctx context.Context, token, id, action string, r receipt) (o fileapi.Operation, err error) {
	data, e := json.Marshal(r.Publication)
	if e != nil {
		return o, e
	}
	err = retry(ctx, func() error {
		b, e := c.request(ctx, "POST", fileapi.Operations+"/"+id+"/publication/"+action, token, "application/json", data, 200)
		if e != nil {
			return e
		}
		if json.Unmarshal(b, &o) != nil || o.ID != id || o.Type != fileapi.Download {
			return errors.New("invalid publication response")
		}
		if o.Status == fileapi.Expired {
			return ErrExpired
		}
		if o.Status == fileapi.Cancelled {
			return ErrCancelled
		}
		if o.Digest != r.Digest || action == "complete" && o.Status != fileapi.Completed || o.Status != fileapi.Completed && o.Status != fileapi.Pending && o.Status != fileapi.PublicationUnknown {
			return domain.ErrConflict
		}
		return nil
	})
	return o, err
}

// The plan lock excludes other writers. The registry lock also excludes
// terminal status cleanup, which can run while the GET is still active.
func (c *Client) saveReceipt(path string, r receipt) error {
	lock, e := registry(c.state)
	if e != nil {
		return e
	}
	defer lock.Close()
	if _, e = os.Stat(path); os.IsNotExist(e) {
		return ErrCancelled
	} else if e != nil {
		return e
	}
	// A crash before rename leaves only a staging file.
	if e = os.Remove(path + ".receipt.tmp"); e != nil && !os.IsNotExist(e) {
		return e
	}
	return saveRecord(path+".receipt", r)
}

func (c *Client) publish(ctx context.Context, token, path string, p downloadPlan, temp string, r receipt) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := c.saveReceipt(path, r); e != nil {
		return e
	}
	o, e := c.publication(ctx, token, p.ID, "prepare", r)
	if errors.Is(e, ErrCancelled) {
		c.finish(token, p.ID)
		return e
	}
	if e != nil {
		return fmt.Errorf("результат подготовки неизвестен, проверьте status: %w", e)
	}
	if o.Status == fileapi.Completed {
		c.finish(token, p.ID)
		return nil
	}
	if e = ctx.Err(); e == nil {
		e = os.Link(temp, p.Destination)
	}
	if e != nil {
		if _, releaseErr := c.publication(ctx, token, p.ID, "release", r); releaseErr == nil {
			os.Remove(path + ".receipt")
		}
		return e
	}
	if e = syncDirectory(filepath.Dir(p.Destination)); e != nil {
		return e
	}
	r.Published = true
	if e = c.saveReceipt(path, r); e != nil {
		return e
	}
	if _, e = c.publication(ctx, token, p.ID, "complete", r); e != nil {
		return fmt.Errorf("файл сохранён, результат подтверждения неизвестен, проверьте status: %w", e)
	}
	c.finish(token, p.ID)
	return nil
}

// Handle a process crash between link and the durable publication receipt.
// A matching destination name alone must never establish completion.
func (r receipt) linked(ctx context.Context, dest string) (bool, error) {
	if r.Published {
		return true, nil
	}
	info, e := os.Lstat(dest)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	st := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || uint64(st.Dev) != r.Device || st.Ino != r.Inode {
		return false, nil
	}
	f, e := os.Open(dest)
	if e != nil {
		return false, e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, contextReader{ctx, f}); e != nil {
		return false, e
	}
	if hex.EncodeToString(h.Sum(nil)) != r.PlainHash {
		return false, domain.ErrConflict
	}
	return true, syncDirectory(filepath.Dir(dest))
}
func (c *Client) resolveReceipt(ctx context.Context, token, path string, p downloadPlan) (o fileapi.Operation, exists bool, err error) {
	b, e := os.ReadFile(path + ".receipt")
	if os.IsNotExist(e) {
		return o, false, nil
	}
	if e != nil {
		return o, false, e
	}
	var r receipt
	if e = json.Unmarshal(b, &r); e != nil {
		return o, false, e
	}
	linked, e := r.linked(ctx, p.Destination)
	if e != nil {
		return o, false, e
	}
	action := "release"
	if linked {
		action = "complete"
	}
	o, e = c.publication(ctx, token, p.ID, action, r)
	if errors.Is(e, ErrCancelled) || errors.Is(e, ErrExpired) {
		e = nil
	}
	if e != nil {
		return o, true, e
	}
	if o.Status == fileapi.Pending {
		os.Remove(path + ".receipt")
	} else {
		c.finish(token, p.ID)
	}
	return o, true, nil
}
func (c *Client) recoverDownload(ctx context.Context, token, id string) (o fileapi.Operation, exists bool, err error) {
	path := filepath.Join(c.folder(token), id)
	if _, e := os.Stat(path + ".receipt"); os.IsNotExist(e) {
		return o, false, nil
	}
	lock, e := lockPlan(path)
	if errors.Is(e, syscall.EWOULDBLOCK) || os.IsNotExist(e) {
		return o, false, nil
	}
	if e != nil {
		return o, false, e
	}
	defer lock.Close()
	var p downloadPlan
	if e = json.NewDecoder(lock).Decode(&p); e != nil {
		return o, false, e
	}
	if p.Type != fileapi.Download || p.ID != id {
		return o, false, domain.ErrConflict
	}
	return c.resolveReceipt(ctx, token, path, p)
}
