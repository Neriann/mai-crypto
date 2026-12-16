package fileclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"

	"coursework/internal/filecrypt"
)

// Use the same validated origin and transport, but no whole-transfer deadline.
// The caller can cancel using ctx.
func (c *Client) fileRequest(ctx context.Context, method, route, token string, body io.Reader, status int) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+route, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	client := *c.http
	client.Timeout = 0
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != status {
		defer resp.Body.Close()
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		var message struct {
			Message string `json:"error"`
		}
		if json.Unmarshal(data, &message) != nil || message.Message == "" {
			message.Message = resp.Status
		}
		return nil, &ResponseError{Status: resp.StatusCode, Message: message.Message}
	}
	return resp, nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

type contextReadSeeker struct {
	contextReader
	io.Seeker
}

func (c *Client) UploadFile(ctx context.Context, token, name, algorithm string, key []byte, source string) error {
	route, err := fileRoute(name)
	if err != nil {
		return err
	}
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("source must be a regular file")
	}
	in, err := os.Open(source)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := c.checkUpload(ctx, token, route); err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", ".upload-encrypted-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := filecrypt.SealStream(algorithm, key, contextReader{ctx, in}, tmp); err != nil {
		return err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return err
	}
	// SectionReader prevents the HTTP transport from closing the owned file.
	stat, err := tmp.Stat()
	if err != nil {
		return err
	}
	if err := c.checkUpload(ctx, token, route); err != nil {
		return err
	}
	resp, err := c.fileRequest(ctx, http.MethodPut, route, token, io.NewSectionReader(tmp, 0, stat.Size()), http.StatusCreated)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

func (c *Client) DownloadFile(ctx context.Context, token, name, algorithm string, key []byte, destination string) error {
	route, err := fileRoute(name)
	if err != nil {
		return err
	}
	if err := checkDestination(destination); err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(destination), ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	defer out.Close()
	resp, err := c.fileRequest(ctx, http.MethodGet, route, token, nil, http.StatusOK)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	encrypted, err := os.CreateTemp("", ".download-encrypted-*")
	if err != nil {
		return err
	}
	defer os.Remove(encrypted.Name())
	defer encrypted.Close()
	if _, err := io.CopyBuffer(encrypted, resp.Body, make([]byte, filecrypt.StreamBatch)); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := checkDestination(destination); err != nil {
		return err
	}
	writeErr := filecrypt.OpenStream(algorithm, key, contextReadSeeker{contextReader{ctx, encrypted}, encrypted}, contextWriter{ctx, out})
	closeErr := out.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return os.Link(out.Name(), destination)
}

func checkDestination(destination string) error {
	_, err := os.Lstat(destination)
	if err == nil {
		return &os.PathError{Op: "create", Path: destination, Err: os.ErrExist}
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

type contextWriter struct {
	ctx    context.Context
	writer io.Writer
}

func (w contextWriter) Write(p []byte) (int, error) {
	if err := w.ctx.Err(); err != nil {
		return 0, err
	}
	return w.writer.Write(p)
}
