package secant

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// fastSignRetries shrinks the backoff between sign attempts for one test and
// turns off the Rekor v2 rate limiter, whose tokens other tests share.
func fastSignRetries(t *testing.T) {
	prevMin, prevMax, prevLimiter := signRetryWaitMin, signRetryWaitMax, RekorV2RateLimiter
	signRetryWaitMin, signRetryWaitMax, RekorV2RateLimiter = time.Millisecond, 10*time.Millisecond, nil
	t.Cleanup(func() { signRetryWaitMin, signRetryWaitMax, RekorV2RateLimiter = prevMin, prevMax, prevLimiter })
}

// failing answers the first n requests with status, or every request if n is
// negative, and passes the rest to next. It records a hash of each request
// body.
type failing struct {
	n      int
	status int

	mu     sync.Mutex
	bodies map[[32]byte]int
	calls  int
}

func (f *failing) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		f.mu.Lock()
		if f.bodies == nil {
			f.bodies = map[[32]byte]int{}
		}
		f.bodies[sha256.Sum256(body)]++
		f.calls++
		fail := f.n < 0 || f.calls <= f.n
		f.mu.Unlock()
		if fail {
			http.Error(w, "upstream connect error", f.status)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func TestSignContentRetriesTransientRekorErrors(t *testing.T) {
	fastSignRetries(t)
	const failures = 3
	rekor := &failing{n: failures, status: http.StatusBadGateway}
	bs := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{"rekor": rekor.wrap}).signer(t)

	if _, err := bs.SignContent(context.Background(), testDSSEContent); err != nil {
		t.Fatalf("SignContent: %v", err)
	}
	if rekor.calls != failures+1 {
		t.Errorf("rekor requests = %d, want %d", rekor.calls, failures+1)
	}
	// Every attempt signs again, so no entry is uploaded twice.
	if len(rekor.bodies) != rekor.calls {
		t.Errorf("distinct rekor entries = %d, want one per request (%d)", len(rekor.bodies), rekor.calls)
	}
}

func TestSignContentGivesUpAtDeadline(t *testing.T) {
	fastSignRetries(t)
	rekor := &failing{n: -1, status: http.StatusServiceUnavailable}
	bs := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{"rekor": rekor.wrap}).signer(t)

	const timeout = 300 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	_, err := bs.SignContent(ctx, testDSSEContent)
	if elapsed := time.Since(start); elapsed > timeout+time.Second {
		t.Errorf("SignContent took %v, want about %v", elapsed, timeout)
	}
	if err == nil || !strings.Contains(err.Error(), "unexpected response: 503") {
		t.Errorf("SignContent error = %v, want the last rekor 503", err)
	}
	if rekor.calls < 2 {
		t.Errorf("rekor requests = %d, want retries", rekor.calls)
	}
}

func TestSignContentDoesNotRetryClientErrors(t *testing.T) {
	fastSignRetries(t)
	tsa := &failing{n: -1, status: http.StatusBadRequest}
	bs := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{"tsa": tsa.wrap}).signer(t)

	_, err := bs.SignContent(context.Background(), testDSSEContent)
	if err == nil || !strings.Contains(err.Error(), "timestamp authority returned 400") {
		t.Errorf("SignContent error = %v, want the tsa 400", err)
	}
	if tsa.calls != 1 {
		t.Errorf("tsa requests = %d, want 1", tsa.calls)
	}
}

func TestIsTransientSignError(t *testing.T) {
	for _, tc := range []struct {
		msg  string
		want bool
	}{
		{"adding rekor v2 entry: unexpected response: 502 bad gateway", true},
		{"adding rekor v2 entry: unexpected response: 429 slow down", true},
		{"adding rekor v2 entry: unexpected response: 501 not implemented", false},
		{"adding rekor v2 entry: unexpected response: 409 conflict", false},
		{"timestamp authority returned 503: upstream connect error", true},
		{"Fulcio returned 500: oops", true},
		{"verifying bundle: bad signature", false},
	} {
		if got := isTransientSignError(errorString(tc.msg)); got != tc.want {
			t.Errorf("isTransientSignError(%q) = %v, want %v", tc.msg, got, tc.want)
		}
	}

	// Dial failures arrive as the wrapped errors net/http produces, not as
	// a status in the message.
	dial := func(inner error) error {
		return fmt.Errorf("adding rekor v2 entry: getting response: %w", &url.Error{
			Op: "Post", URL: "https://rekor.example/api/v2/log/entries",
			Err: &net.OpError{Op: "dial", Net: "tcp", Err: inner},
		})
	}
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"connection refused", dial(&os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}), true},
		{"connection reset", dial(&os.SyscallError{Syscall: "read", Err: syscall.ECONNRESET}), true},
		{"no such host", dial(&net.DNSError{Err: "no such host", Name: "rekor.example", IsNotFound: true}), true},
		{"resolver failure", dial(&net.DNSError{Err: "server misbehaving", Name: "rekor.example", IsTemporary: true}), true},
		{"dial timeout", dial(&timeoutError{}), true},
		{"permission denied", dial(&os.SyscallError{Syscall: "connect", Err: syscall.EACCES}), false},
		{"context canceled", fmt.Errorf("adding rekor v2 entry: %w", context.Canceled), false},
	} {
		if got := isTransientSignError(tc.err); got != tc.want {
			t.Errorf("isTransientSignError(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return true }

// TestSignContentRetriesRefusedConnections points the Rekor v2 leg at a
// closed port, so every upload fails at dial time, and checks that the sign
// keeps trying until its deadline instead of giving up on the first refusal.
// Each attempt fetches a fresh timestamp, so the TSA call count is the
// attempt count.
func TestSignContentRetriesRefusedConnections(t *testing.T) {
	fastSignRetries(t)
	tsa := &failing{}
	fs := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{"tsa": tsa.wrap})
	fs.rekor.Close()
	bs := fs.signer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := bs.SignContent(ctx, testDSSEContent)
	if err == nil || !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("SignContent error = %v, want a refused connection", err)
	}
	if tsa.calls < 2 {
		t.Errorf("sign attempts = %d, want at least 2", tsa.calls)
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }

func TestSignContentRetriesDroppedConnections(t *testing.T) {
	fastSignRetries(t)
	var dropped bool
	drop := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !dropped {
				dropped = true
				hj, ok := w.(http.Hijacker)
				if !ok {
					t.Error("response writer cannot be hijacked")
					return
				}
				conn, _, err := hj.Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_ = conn.Close()
				return
			}
			next.ServeHTTP(w, r)
		})
	}
	bs := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{"rekor": drop}).signer(t)

	if _, err := bs.SignContent(context.Background(), testDSSEContent); err != nil {
		t.Fatalf("SignContent: %v", err)
	}
}
