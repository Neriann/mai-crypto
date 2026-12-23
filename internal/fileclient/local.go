package fileclient

import (
	"context"
	"errors"
	"io"
	"os"

	"coursework/internal/filecrypt"
)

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

func (c *Client) UploadFile(ctx context.Context, token, name, algorithm string, key []byte, source string) error {
	return c.uploadFile(ctx, token, name, algorithm, key, source, filecrypt.SealStream)
}

func (c *Client) UploadAccountFile(ctx context.Context, token, name, algorithm, source string) error {
	key, err := c.accountKey(token)
	if err != nil {
		return err
	}
	defer clear(key)
	return c.uploadFile(ctx, token, name, algorithm, key, source, filecrypt.SealAccountStream)
}

func (c *Client) uploadFile(ctx context.Context, token, name, algorithm string, key []byte, source string,
	seal func(string, []byte, io.Reader, io.Writer) error) error {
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
	return c.prepare(ctx, token, name, func(w io.Writer) error {
		return seal(algorithm, key, &countedReader{contextReader{ctx, in}, startPhase(ctx, Encrypt, info.Size())}, w)
	})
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
