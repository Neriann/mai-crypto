package fileclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"coursework/internal/filecrypt"
)

func (c *Client) UploadFile(ctx context.Context, token, name, algorithm string, key []byte, source string) error {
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
	data, err := readBounded(in, filecrypt.MaxPlaintext)
	if err != nil {
		return err
	}
	return c.Upload(ctx, token, name, algorithm, key, data)
}

func (c *Client) DownloadFile(ctx context.Context, token, name, algorithm string, key []byte, destination string) error {
	data, err := c.Download(ctx, token, name, algorithm, key)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(destination), ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	_, writeErr := out.Write(data)
	closeErr := out.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	return os.Link(out.Name(), destination)
}
