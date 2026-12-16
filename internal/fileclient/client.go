package fileclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"coursework/internal/fileapi"
	"coursework/internal/filecrypt"
	"coursework/internal/filestore"
)

type Client struct {
	base string
	http *http.Client
}

type ResponseError struct {
	Status  int
	Message string
}

func (e *ResponseError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.Status, e.Message)
}

func New(address string) (*Client, error) {
	base, err := url.Parse(address)
	if err != nil || base == nil || (base.Scheme != "http" && base.Scheme != "https") ||
		base.Hostname() == "" || (base.Path != "" && base.Path != "/") || base.User != nil ||
		base.RawQuery != "" || base.ForceQuery || base.Fragment != "" {
		return nil, errors.New("server address must be an HTTP(S) origin")
	}
	return &Client{
		base: strings.TrimSuffix(base.String(), "/"),
		http: &http.Client{
			Timeout:       45 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func (c *Client) Register(ctx context.Context, login, password string) error {
	_, err := c.credentials(ctx, fileapi.Register, login, password, http.StatusCreated)
	return err
}

func (c *Client) Login(ctx context.Context, login, password string) (string, error) {
	data, err := c.credentials(ctx, fileapi.Login, login, password, http.StatusOK)
	if err != nil {
		return "", err
	}
	var session fileapi.Session
	if err := json.Unmarshal(data, &session); err != nil {
		return "", err
	}
	if session.Token == "" {
		return "", errors.New("server returned an empty token")
	}
	return session.Token, nil
}

func (c *Client) Logout(ctx context.Context, token string) error {
	_, err := c.request(ctx, http.MethodPost, fileapi.Logout, token, "", nil, http.StatusNoContent)
	return err
}

func (c *Client) credentials(ctx context.Context, route, login, password string, status int) ([]byte, error) {
	data, err := json.Marshal(fileapi.Credentials{Login: login, Password: password})
	if err != nil {
		return nil, err
	}
	return c.request(ctx, http.MethodPost, route, "", "application/json", data, status)
}

func (c *Client) List(ctx context.Context, token string) ([]fileapi.File, error) {
	data, err := c.request(ctx, http.MethodGet, fileapi.Files, token, "", nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	var files []fileapi.File
	err = json.Unmarshal(data, &files)
	return files, err
}

func (c *Client) Upload(ctx context.Context, token, name, algorithm string, key, plaintext []byte) error {
	route, err := fileRoute(name)
	if err != nil {
		return err
	}
	if err := c.checkUpload(ctx, token, route); err != nil {
		return err
	}
	envelope, err := filecrypt.Seal(algorithm, key, plaintext)
	if err != nil {
		return err
	}
	if err := c.checkUpload(ctx, token, route); err != nil {
		return err
	}
	_, err = c.request(ctx, http.MethodPut, route, token, "application/octet-stream", envelope, http.StatusCreated)
	return err
}

// Checks are advisory; the server's atomic publication resolves concurrent uploads.
func (c *Client) checkUpload(ctx context.Context, token, route string) error {
	_, err := c.request(ctx, http.MethodHead, route, token, "", nil, http.StatusOK)
	if err == nil {
		return &ResponseError{Status: http.StatusConflict, Message: "already exists"}
	}
	var response *ResponseError
	if errors.As(err, &response) && response.Status == http.StatusNotFound {
		return nil
	}
	return err
}

func (c *Client) Download(ctx context.Context, token, name, algorithm string, key []byte) ([]byte, error) {
	route, err := fileRoute(name)
	if err != nil {
		return nil, err
	}
	data, err := c.request(ctx, http.MethodGet, route, token, "", nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	return filecrypt.Open(algorithm, key, data)
}

func (c *Client) Delete(ctx context.Context, token, name string) error {
	route, err := fileRoute(name)
	if err != nil {
		return err
	}
	_, err = c.request(ctx, http.MethodDelete, route, token, "", nil, http.StatusNoContent)
	return err
}

func fileRoute(name string) (string, error) {
	if !filestore.ValidName(name) {
		return "", filestore.ErrName
	}
	return fileapi.Files + "/" + url.PathEscape(name), nil
}

func (c *Client) request(ctx context.Context, method, route, token, contentType string, body []byte, status int) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, method, c.base+route, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != status {
		data, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		var message fileapi.Error
		if json.Unmarshal(data, &message) != nil || message.Message == "" {
			message.Message = response.Status
		}
		return nil, &ResponseError{Status: response.StatusCode, Message: message.Message}
	}
	return readBounded(response.Body, filecrypt.MaxEnvelope)
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, filecrypt.ErrTooLarge
	}
	return data, nil
}
