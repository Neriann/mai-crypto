package fileserver

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"coursework/internal/domain"
	"coursework/internal/fileapi"
	"coursework/internal/server/loginlimit"
	"coursework/internal/validation"
)

func (s *Server) credentials(w http.ResponseWriter, r *http.Request, register bool) {
	var input fileapi.Credentials
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, fileapi.MaxCredentials))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF ||
		!validation.ValidLogin(input.Login) || len(input.Password) < 8 || len(input.Password) > 256 {
		fail(w, http.StatusBadRequest, "login must use 1–64 ASCII letters, digits, underscores or hyphens; password must be 8–256 bytes")
		return
	}
	if register {
		if err := s.auth.Register(input.Login, input.Password); err != nil {
			storeError(w, err)
			return
		}
		w.WriteHeader(http.StatusCreated)
		return
	}
	if r.Context().Err() != nil {
		fail(w, http.StatusRequestTimeout, "login request canceled")
		return
	}
	attempt, rejected := s.loginLimit.Reserve(clientIP(r.RemoteAddr), input.Login)
	if attempt == nil {
		seconds := int((rejected.RetryAfter + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(seconds))
		s.logLoginLimit(w, r, "login request rejected", string(rejected.Reason),
			"status", http.StatusTooManyRequests, "retry_after", seconds)
		fail(w, http.StatusTooManyRequests, "Слишком много попыток входа. Повторите попытку позже.")
		return
	}
	pair, err := s.authenticate(w, r, input, attempt)
	if r.Context().Err() != nil {
		fail(w, http.StatusRequestTimeout, "login request canceled")
		return
	}
	s.sessionResponse(w, pair, err)
}

func clientIP(remote string) string {
	if addr, err := netip.ParseAddrPort(remote); err == nil {
		return addr.Addr().Unmap().WithZone("").String()
	}
	if addr, err := netip.ParseAddr(remote); err == nil {
		return addr.Unmap().WithZone("").String()
	}
	// Requests without a TCP peer share one limit, including in-process transports.
	return "unknown"
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, input fileapi.Credentials, attempt *loginlimit.Attempt) (fileapi.Session, error) {
	result := loginlimit.NoResult
	defer func() {
		if attempt.Finish(result) {
			s.logLoginLimit(w, r, "temporary login block started", "block_started")
		}
	}()
	pair, err := s.auth.Authenticate(r.Context(), input.Login, input.Password)
	switch {
	case errors.Is(err, domain.ErrCredentials):
		result = loginlimit.InvalidCredentials
	case err == nil:
		result = loginlimit.Success
	}
	return pair, err
}

const loginLogInterval = 10 * time.Second

func (s *Server) logLoginLimit(w http.ResponseWriter, r *http.Request, message, reason string, extra ...any) {
	s.loginLogMu.Lock()
	now := time.Now()
	if now.Before(s.loginLogs[reason]) {
		s.loginLogMu.Unlock()
		return
	}
	s.loginLogs[reason] = now.Add(loginLogInterval)
	s.loginLogMu.Unlock()
	attrs := []any{"reason", reason, "request_id", w.Header().Get("X-Request-ID")}
	slog.WarnContext(r.Context(), message, append(attrs, extra...)...)
}

func (s *Server) issue(w http.ResponseWriter, refresh string) {
	pair, err := s.auth.Refresh(refresh)
	s.sessionResponse(w, pair, err)
}

func (s *Server) sessionResponse(w http.ResponseWriter, pair fileapi.Session, err error) {
	switch {
	case errors.Is(err, domain.ErrCredentials):
		fail(w, http.StatusUnauthorized, "invalid login or password")
	case errors.Is(err, domain.ErrUnauthorized):
		fail(w, http.StatusUnauthorized, "invalid session")
	case err != nil:
		storeError(w, err)
	default:
		writeJSON(w, http.StatusOK, pair)
	}
}

func bearer(r *http.Request) string {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) != 64 {
		return ""
	}
	return token
}
func (s *Server) login(r *http.Request) (string, bool) {
	user, err := s.auth.Login(bearer(r))
	return user, err == nil
}
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if err := s.auth.Logout(bearer(r)); err != nil {
		if errors.Is(err, domain.ErrUnauthorized) {
			fail(w, http.StatusUnauthorized, "invalid session")
		} else {
			storeError(w, err)
		}
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
