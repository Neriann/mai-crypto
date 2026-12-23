package loginlimit

import (
	"slices"
	"sync"
	"time"
)

const (
	ipLimit       = 20
	ipWindow      = time.Minute
	loginLimit    = 5
	loginWindow   = 5 * time.Minute
	blockDuration = time.Minute

	maxIPs          = 4096
	maxLogins       = 4096
	cleanupInterval = 5 * time.Second
	pendingRetry    = time.Second
)

type Reason string

const (
	IPLimit       Reason = "ip_limit"
	LoginLimit    Reason = "login_limit"
	LoginBlocked  Reason = "login_blocked"
	IPCapacity    Reason = "ip_capacity"
	LoginCapacity Reason = "login_capacity"
)

type Rejection struct {
	Reason     Reason
	RetryAfter time.Duration
}

type Result int

const (
	NoResult Result = iota
	InvalidCredentials
	Success
)

type loginState struct {
	failures     []time.Time
	blockedUntil time.Time
	inFlight     int
}

type LoginAttemptLimiter struct {
	mu          sync.Mutex
	ips         map[string][]time.Time
	logins      map[string]*loginState
	nextCleanup time.Time
}

func New() *LoginAttemptLimiter {
	return &LoginAttemptLimiter{
		ips:    make(map[string][]time.Time),
		logins: make(map[string]*loginState),
	}
}

// Reserve charges the IP even if the login check rejects the request.
// Each admitted attempt must be finished once, after credential checking stops.
func (l *LoginAttemptLimiter) Reserve(ip, login string) (*Attempt, Rejection) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()

	requests := trimWindow(l.ips[ip], now, ipWindow)
	if len(requests) == ipLimit {
		return nil, Rejection{IPLimit, requests[0].Add(ipWindow).Sub(now)}
	}
	if requests == nil && len(l.ips) >= maxIPs {
		return nil, Rejection{IPCapacity, max(pendingRetry, l.nextCleanup.Sub(now))}
	}
	l.ips[ip] = append(requests, now)
	if l.nextCleanup.IsZero() {
		l.scheduleCleanup(now)
	}

	state := l.logins[login]
	if state == nil {
		if len(l.logins) >= maxLogins {
			return nil, Rejection{LoginCapacity, max(pendingRetry, l.nextCleanup.Sub(now))}
		}
		state = &loginState{}
		l.logins[login] = state
	}
	state.expire(now)
	if now.Before(state.blockedUntil) {
		return nil, Rejection{LoginBlocked, state.blockedUntil.Sub(now)}
	}
	if len(state.failures)+state.inFlight >= loginLimit {
		return nil, Rejection{LoginLimit, pendingRetry}
	}
	state.inFlight++
	return &Attempt{limiter: l, login: login, state: state}, Rejection{}
}

type Attempt struct {
	limiter *LoginAttemptLimiter
	login   string
	state   *loginState
}

// Finish releases the reservation and reports whether a new block started.
func (a *Attempt) Finish(result Result) (blocked bool) {
	l := a.limiter
	l.mu.Lock()
	defer l.mu.Unlock()
	state := a.state
	now := time.Now()
	state.inFlight--
	state.expire(now)

	switch result {
	case Success:
		state.failures = nil
	case InvalidCredentials:
		state.failures = append(state.failures, now)
		if len(state.failures) == loginLimit {
			state.blockedUntil = now.Add(blockDuration)
			state.failures = nil
			return true
		}
	}
	if state.empty() {
		delete(l.logins, a.login)
	}
	return false
}

func (s *loginState) expire(now time.Time) {
	if !now.Before(s.blockedUntil) {
		s.blockedUntil = time.Time{}
	}
	s.failures = trimWindow(s.failures, now, loginWindow)
}

func (s *loginState) empty() bool {
	return s.inFlight == 0 && len(s.failures) == 0 && s.blockedUntil.IsZero()
}

func trimWindow(times []time.Time, now time.Time, window time.Duration) []time.Time {
	cutoff := now.Add(-window)
	expired := 0
	for expired < len(times) && !times[expired].After(cutoff) {
		expired++
	}
	return slices.Delete(times, 0, expired)
}

func (l *LoginAttemptLimiter) prune(now time.Time) {
	for ip, requests := range l.ips {
		if requests = trimWindow(requests, now, ipWindow); len(requests) > 0 {
			l.ips[ip] = requests
		} else {
			delete(l.ips, ip)
		}
	}
	for login, state := range l.logins {
		state.expire(now)
		if state.empty() {
			delete(l.logins, login)
		}
	}
}

func (l *LoginAttemptLimiter) scheduleCleanup(now time.Time) {
	l.nextCleanup = now.Add(cleanupInterval)
	time.AfterFunc(cleanupInterval, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		now := time.Now()
		l.prune(now)
		l.nextCleanup = time.Time{}
		if len(l.ips) > 0 || len(l.logins) > 0 {
			l.scheduleCleanup(now)
		}
	})
}
