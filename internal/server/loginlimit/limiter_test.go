package loginlimit

import (
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func admitted(t *testing.T, limiter *LoginAttemptLimiter, ip, login string) *Attempt {
	t.Helper()
	attempt, rejected := limiter.Reserve(ip, login)
	if attempt == nil {
		t.Fatalf("reserve %s/%s: %+v", ip, login, rejected)
	}
	return attempt
}

func denied(t *testing.T, limiter *LoginAttemptLimiter, ip, login string, reason Reason, wait time.Duration) {
	t.Helper()
	attempt, rejected := limiter.Reserve(ip, login)
	if attempt != nil || rejected != (Rejection{reason, wait}) {
		t.Fatalf("reserve %s/%s: attempt %v, rejection %+v, want %s/%s", ip, login, attempt != nil, rejected, reason, wait)
	}
}

func TestLoginLimitAndBlockExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New()
		for i := range loginLimit {
			blocked := admitted(t, l, strconv.Itoa(i), "alice").Finish(InvalidCredentials)
			if blocked != (i == loginLimit-1) {
				t.Fatalf("attempt %d, blocked %v", i+1, blocked)
			}
		}
		denied(t, l, "other", "alice", LoginBlocked, blockDuration)
		time.Sleep(blockDuration - time.Millisecond)
		denied(t, l, "other", "alice", LoginBlocked, time.Millisecond)
		time.Sleep(time.Millisecond)
		for i := range loginLimit {
			if blocked := admitted(t, l, "other", "alice").Finish(InvalidCredentials); blocked != (i == loginLimit-1) {
				t.Fatalf("new cycle attempt %d, blocked %v", i+1, blocked)
			}
		}
	})
}

func TestLoginFailureWindowAndSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New()
		admitted(t, l, "ip", "alice").Finish(InvalidCredentials)
		time.Sleep(time.Minute)
		for range 3 {
			admitted(t, l, "ip", "alice").Finish(InvalidCredentials)
		}
		time.Sleep(loginWindow - time.Minute)
		if admitted(t, l, "ip", "alice").Finish(InvalidCredentials) {
			t.Fatal("aged-out failure still counted")
		}
		admitted(t, l, "ip", "alice").Finish(Success)
		for range loginLimit - 1 {
			if admitted(t, l, "ip", "alice").Finish(InvalidCredentials) {
				t.Fatal("success did not reset the failure count")
			}
		}
	})
}

func TestIPSlidingWindowIncludesSuccessAndLoginRejections(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New()
		admitted(t, l, "ip", "alice").Finish(Success)
		time.Sleep(10 * time.Second)
		for range loginLimit {
			admitted(t, l, "ip", "alice").Finish(InvalidCredentials)
		}
		for range ipLimit - loginLimit - 1 {
			denied(t, l, "ip", "alice", LoginBlocked, blockDuration)
		}
		denied(t, l, "ip", "bob", IPLimit, 50*time.Second)
		time.Sleep(50 * time.Second)
		admitted(t, l, "ip", "bob").Finish(Success)
		denied(t, l, "ip", "bob", IPLimit, 10*time.Second)
	})
}

func TestConcurrentReservations(t *testing.T) {
	for _, test := range []struct {
		name   string
		sameIP bool
		want   int
		reason Reason
	}{
		{"one login across IPs", false, loginLimit, LoginLimit},
		{"one IP across logins", true, ipLimit, IPLimit},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := New()
				const clients = 64
				attempts := make(chan *Attempt, clients)
				var wg sync.WaitGroup
				for i := range clients {
					wg.Go(func() {
						ip, login := strconv.Itoa(i), "alice"
						if test.sameIP {
							ip, login = "ip", strconv.Itoa(i)
						}
						attempt, rejected := l.Reserve(ip, login)
						if attempt != nil {
							attempts <- attempt
						} else if rejected.Reason != test.reason || rejected.RetryAfter <= 0 {
							t.Errorf("unexpected rejection: %+v", rejected)
						}
					})
				}
				wg.Wait()
				close(attempts)
				if got := len(attempts); got != test.want {
					t.Errorf("admitted %d requests, want %d", got, test.want)
				}
				for attempt := range attempts {
					wg.Go(func() { attempt.Finish(InvalidCredentials) })
				}
				wg.Wait()
				if !test.sameIP {
					denied(t, l, "new", "alice", LoginBlocked, blockDuration)
				}
			})
		})
	}
}

func TestCapacityAndAutomaticCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := New()
		for i := range maxLogins {
			admitted(t, l, strconv.Itoa(i/ipLimit), strconv.Itoa(i)).Finish(InvalidCredentials)
		}
		denied(t, l, "new", "new", LoginCapacity, cleanupInterval)
		for i := range maxIPs - len(l.ips) {
			admitted(t, l, "extra-"+strconv.Itoa(i), "0").Finish(NoResult)
		}
		denied(t, l, "another", "0", IPCapacity, cleanupInterval)
		if len(l.ips) != maxIPs || len(l.logins) != maxLogins || len(l.logins["0"].failures) != 1 {
			t.Fatal("active records were evicted")
		}
		active := admitted(t, l, "extra-0", "0")
		time.Sleep(loginWindow + cleanupInterval)
		synctest.Wait()
		l.mu.Lock()
		ips, logins := len(l.ips), len(l.logins)
		l.mu.Unlock()
		if ips != 0 || logins != 1 {
			t.Fatalf("cleanup left %d IPs and %d logins", ips, logins)
		}
		active.Finish(NoResult)
		admitted(t, l, "another", "new").Finish(Success)
	})
}
