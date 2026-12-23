package fileclient

import (
	"context"
	"coursework/internal/fileapi"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"strconv"
	"time"
)

type session struct {
	pair      fileapi.Session
	user      string
	flight    *flight
	active    map[string]bool
	exchanges map[string]*localExchange
}
type flight struct {
	done chan struct{}
	err  error
}

func (c *Client) saveSession(user string, p fileapi.Session) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessions[p.Token] = &session{pair: p, user: user, active: map[string]bool{}, exchanges: map[string]*localExchange{}}
}
func (c *Client) forget(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.sessions[token]; s != nil {
		for _, x := range s.exchanges {
			x.stop()
		}
	}
	delete(c.sessions, token)
}
func (c *Client) access(token string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := c.sessions[token]; s != nil {
		return s.pair.Token
	}
	return token
}
func transient(err error) bool {
	var resp *ResponseError
	var network net.Error
	return errors.As(err, &resp) && (resp.Status >= 500 || resp.Status == 408 || resp.Status == 429) || errors.As(err, &network) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}
func pause(ctx context.Context, i int) error {
	d := 250 * time.Millisecond << i
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d + rand.N(d/2)):
		return nil
	}
}
func retry(ctx context.Context, run func() error) error {
	for i := 0; ; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := run()
		if i == 2 || !transient(err) {
			return err
		}
		if err = pause(ctx, i); err != nil {
			return err
		}
	}
}
func (c *Client) renew(ctx context.Context, token, used string, denied error) error {
	c.mu.Lock()
	s := c.sessions[token]
	if s == nil || s.pair.Refresh == "" {
		c.mu.Unlock()
		return denied
	}
	if s.pair.Token != used {
		c.mu.Unlock()
		return nil
	}
	f := s.flight
	if f == nil {
		f = &flight{done: make(chan struct{})}
		s.flight = f
		refresh := s.pair.Refresh
		go func() {
			// A cancelled waiter must not abort rotation for other requests.
			ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
			defer cancel()
			var pair fileapi.Session
			err := retry(ctx, func() error {
				req, e := http.NewRequestWithContext(ctx, "POST", c.base+fileapi.Refresh, nil)
				if e != nil {
					return e
				}
				req.Header.Set("Authorization", "Bearer "+refresh)
				client := *c.http
				client.Timeout = 1800 * time.Millisecond
				resp, e := client.Do(req)
				if e != nil {
					return e
				}
				defer resp.Body.Close()
				if resp.StatusCode != 200 {
					return responseError(resp)
				}
				if e = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&pair); e != nil {
					return e
				}
				if pair.Token == "" || pair.Refresh == "" {
					return errors.New("invalid refresh response")
				}
				return nil
			})
			c.mu.Lock()
			defer c.mu.Unlock()
			if err == nil {
				s.pair = pair
			}
			f.err = err
			s.flight = nil
			close(f.done)
		}()
	}
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-f.done:
		return f.err
	}
}
func responseError(resp *http.Response) error {
	var message fileapi.Error
	if json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&message) != nil || message.Message == "" {
		message.Message = resp.Status
	}
	result := &ResponseError{Status: resp.StatusCode, Message: message.Message}
	if seconds, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && seconds > 0 {
		result.RetryAfter = seconds
	}
	return result
}
func (c *Client) send(ctx context.Context, method, route, token, kind string, body func() io.Reader, status int, op *fileapi.Operation) (*http.Response, error) {
	for attempt := 0; ; attempt++ {
		access := c.access(token)
		var r io.Reader
		if body != nil {
			r = body()
		}
		req, err := http.NewRequestWithContext(ctx, method, c.base+route, r)
		if err != nil {
			return nil, err
		}
		if access != "" {
			req.Header.Set("Authorization", "Bearer "+access)
		}
		if kind != "" {
			req.Header.Set("Content-Type", kind)
		}
		if op != nil {
			req.Header.Set("Operation-ID", op.ID)
		}
		if op != nil && method == "PUT" {
			req.Header.Set("Content-SHA256", op.Digest)
			req.ContentLength = op.Size
			if reader, ok := r.(*countedReader); ok && reader.phase != nil {
				p := ctx.Value(progressKey{}).(*Progress)
				trace := &httptrace.ClientTrace{WroteRequest: func(info httptrace.WroteRequestInfo) {
					if info.Err == nil && reader.phase.bytes.Load() == op.Size {
						confirmed := &phase{stage: Confirm, start: time.Now()}
						confirmed.bytes.Store(op.Size)
						p.current.CompareAndSwap(reader.phase, confirmed)
					}
				}}
				req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
			}
		}
		client := *c.http
		if op != nil || body == nil {
			client.Timeout = 30 * time.Minute
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == status {
			return resp, nil
		}
		err = responseError(resp)
		resp.Body.Close()
		if resp.StatusCode != 401 || attempt > 0 {
			return nil, err
		}
		if err = c.renew(ctx, token, access, err); err != nil {
			return nil, err
		}
	}
}
