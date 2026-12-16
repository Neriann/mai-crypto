package fileclient

import (
	"context"
	"errors"
	"io"
	"net/http"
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
	return c.prepare(ctx, token, name, func(w io.Writer) error {
		if err := filecrypt.SealStream(algorithm, key, &countedReader{contextReader{ctx, in}, startPhase(ctx, Encrypt, info.Size())}, w); err != nil {
			return err
		}
		return c.checkUpload(ctx, token, route)
	})
}

func (c *Client) DownloadFile(ctx context.Context, token, name, algorithm string, key []byte, destination string) error {
	route, err := fileRoute(name)
	if err != nil {
		return err
	}
	if err := checkDestination(destination); err != nil {
		return err
	}
	return retry(ctx, func() error {
		dir, release, err := c.workspace(destination)
		if err != nil {
			return err
		}
		defer release()
		out, err := os.CreateTemp(dir, "plain-")
		if err != nil {
			return err
		}
		defer os.Remove(out.Name())
		defer out.Close()
		resp, err := c.send(ctx, http.MethodGet, route, token, "", nil, http.StatusOK, nil)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		encrypted, err := os.CreateTemp(dir, "cipher-")
		if err != nil {
			return err
		}
		defer os.Remove(encrypted.Name())
		defer encrypted.Close()
		received, err := io.CopyBuffer(encrypted, &countedReader{resp.Body, startPhase(ctx, Receive, resp.ContentLength)}, make([]byte, filecrypt.StreamBatch))
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := checkDestination(destination); err != nil {
			return err
		}
		reader := &countedReader{encrypted, startPhase(ctx, Verify, received)}
		writeErr := filecrypt.OpenStreamObserved(algorithm, key, contextReadSeeker{contextReader{ctx, reader}, encrypted}, contextWriter{ctx, out}, func(body int64) {
			reader.phase = startPhase(ctx, Decrypt, body)
		})
		closeErr := out.Close()
		if err := errors.Join(writeErr, closeErr); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if phase := startPhase(ctx, Publish, 0); phase != nil {
			phase.bytes.Store(received)
		}
		return os.Link(out.Name(), destination)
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
