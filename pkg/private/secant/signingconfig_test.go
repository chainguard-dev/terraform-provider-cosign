package secant

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
)

// testClock is a settable clock for signing config reloads.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// scriptedLoader returns the configs (or errors) it is set to, counting calls.
type scriptedLoader struct {
	mu    sync.Mutex
	sc    *root.SigningConfig
	err   error
	calls int
}

func (l *scriptedLoader) set(sc *root.SigningConfig, err error) {
	l.mu.Lock()
	l.sc, l.err = sc, err
	l.mu.Unlock()
}

func (l *scriptedLoader) load(context.Context) (*root.SigningConfig, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	return l.sc, l.err
}

func (l *scriptedLoader) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.calls
}

// testSigningConfig returns a signing config over the given Fulcio, Rekor v2
// and TSA servers, with the Rekor log valid over [rekorStart, rekorEnd)
// (rekorEnd zero for no end).
func testSigningConfig(t *testing.T, fulcioURL, rekorURL, tsaURL string, rekorStart, rekorEnd time.Time) *root.SigningConfig {
	t.Helper()
	start := time.Now().Add(-time.Hour)
	anyOne := root.ServiceConfiguration{Selector: prototrustroot.ServiceSelector_ANY}
	sc, err := root.NewSigningConfig(root.SigningConfigMediaType02,
		[]root.Service{{URL: fulcioURL, MajorAPIVersion: 1, ValidityPeriodStart: start}}, nil,
		[]root.Service{{URL: rekorURL, MajorAPIVersion: 2, ValidityPeriodStart: rekorStart, ValidityPeriodEnd: rekorEnd}}, anyOne,
		[]root.Service{{URL: tsaURL, MajorAPIVersion: 1, ValidityPeriodStart: start}}, anyOne)
	if err != nil {
		t.Fatal(err)
	}
	return sc
}

// counter wraps a handler and counts its requests.
type counter struct{ n atomic.Int32 }

func (c *counter) wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.n.Add(1)
		next.ServeHTTP(w, r)
	})
}

// countedSigstore is a fakeSigstore with a request counter per server.
type countedSigstore struct {
	*fakeSigstore
	fulcioHits, rekorHits counter
}

func newCountedSigstore(t *testing.T) *countedSigstore {
	c := &countedSigstore{}
	c.fakeSigstore = newFakeSigstore(t, map[string]func(http.Handler) http.Handler{
		"fulcio": c.fulcioHits.wrap,
		"rekor":  c.rekorHits.wrap,
	})
	return c
}

// config returns a signing config over c's servers with a currently valid
// Rekor log.
func (c *countedSigstore) config(t *testing.T) *root.SigningConfig {
	return testSigningConfig(t, c.fulcio.URL, c.rekor.URL, c.tsa.URL, time.Now().Add(-time.Hour), time.Time{})
}

// loaderSigner returns a BundleSigner that loads its signing config with l,
// timed by clock, with a one-hour TTL.
func loaderSigner(t *testing.T, f *fakeSigstore, l *scriptedLoader, clock *testClock) *BundleSigner {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	token := enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(`{"sub":"signer","iss":"https://issuer.example.com"}`)) + ".sig"
	bs, err := NewBundleSigner(staticOIDC(token),
		WithSigningConfigLoader(l.load, time.Hour), withClock(clock.now), WithTrustedMaterial(f.vs))
	if err != nil {
		t.Fatal(err)
	}
	// With no trusted material, sign.Bundle skips verifying the stand-in
	// services' responses.
	bs.trustedMaterial = nil
	return bs
}

func mustSign(t *testing.T, bs *BundleSigner) {
	t.Helper()
	if _, err := bs.SignContent(context.Background(), testDSSEContent); err != nil {
		t.Fatalf("SignContent: %v", err)
	}
}

// TestSigningConfigReloadsAfterTTL checks that the signing config is reloaded
// once the TTL passes, not before, and that signs then use the new Rekor log.
func TestSigningConfigReloadsAfterTTL(t *testing.T) {
	a, b := newCountedSigstore(t), newCountedSigstore(t)
	clock := &testClock{t: time.Now()}
	l := &scriptedLoader{sc: a.config(t)}
	bs := loaderSigner(t, a.fakeSigstore, l, clock)

	mustSign(t, bs)
	l.set(testSigningConfig(t, a.fulcio.URL, b.rekor.URL, a.tsa.URL, time.Now().Add(-time.Hour), time.Time{}), nil)
	clock.advance(59 * time.Minute)
	mustSign(t, bs)
	if got := l.count(); got != 1 {
		t.Errorf("loads before the TTL = %d, want 1", got)
	}
	if got := b.rekorHits.n.Load(); got != 0 {
		t.Errorf("new Rekor got %d requests before the TTL, want 0", got)
	}

	clock.advance(time.Minute)
	mustSign(t, bs)
	if got := l.count(); got != 2 {
		t.Errorf("loads after the TTL = %d, want 2", got)
	}
	if got, want := [2]int32{a.rekorHits.n.Load(), b.rekorHits.n.Load()}, [2]int32{2, 1}; got != want {
		t.Errorf("Rekor requests (old, new) = %v, want %v", got, want)
	}
}

// TestSigningConfigKeepsLastGoodOnFailedReload checks that a failed reload
// keeps the last good config and isn't retried on every sign.
func TestSigningConfigKeepsLastGoodOnFailedReload(t *testing.T) {
	a := newCountedSigstore(t)
	clock := &testClock{t: time.Now()}
	l := &scriptedLoader{sc: a.config(t)}
	bs := loaderSigner(t, a.fakeSigstore, l, clock)

	l.set(nil, errors.New("tuf unavailable"))
	clock.advance(time.Hour)
	mustSign(t, bs)
	mustSign(t, bs)
	if got := l.count(); got != 2 {
		t.Errorf("loads = %d, want 2 (one failed reload, no retry before the retry interval)", got)
	}
	if got := a.rekorHits.n.Load(); got != 2 {
		t.Errorf("Rekor requests = %d, want 2 with the last good config", got)
	}

	// A loader that returns no config is a failure too.
	l.set(nil, nil)
	clock.advance(signingConfigRetryInterval)
	mustSign(t, bs)
	if got := l.count(); got != 3 {
		t.Errorf("loads = %d, want 3 after the retry interval", got)
	}
	if got := a.rekorHits.n.Load(); got != 3 {
		t.Errorf("Rekor requests = %d, want 3 with the last good config", got)
	}
}

// TestSigningConfigReloadsWhenNoRekorLogIsValid checks that a sign that finds
// no valid Rekor log reloads the config once and signs with the new shard.
func TestSigningConfigReloadsWhenNoRekorLogIsValid(t *testing.T) {
	a, b := newCountedSigstore(t), newCountedSigstore(t)
	clock := &testClock{t: time.Now()}
	retired := testSigningConfig(t, a.fulcio.URL, a.rekor.URL, a.tsa.URL, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour))
	l := &scriptedLoader{sc: retired}
	bs := loaderSigner(t, a.fakeSigstore, l, clock)

	l.set(testSigningConfig(t, a.fulcio.URL, b.rekor.URL, a.tsa.URL, time.Now().Add(-time.Hour), time.Time{}), nil)
	mustSign(t, bs)
	if got := l.count(); got != 2 {
		t.Errorf("loads = %d, want 2", got)
	}
	if got, want := [2]int32{a.rekorHits.n.Load(), b.rekorHits.n.Load()}, [2]int32{0, 1}; got != want {
		t.Errorf("Rekor requests (retired, new) = %v, want %v", got, want)
	}

	// When the reload still has no valid log, the sign fails after one
	// reload rather than looping.
	l.set(retired, nil)
	clock.advance(time.Hour)
	_, err := bs.SignContent(context.Background(), testDSSEContent)
	if !errors.Is(err, errSelectingRekorLogs) {
		t.Fatalf("SignContent error = %v, want %v", err, errSelectingRekorLogs)
	}
	if got := l.count(); got != 4 {
		t.Errorf("loads = %d, want 4 (the TTL reload and one forced reload)", got)
	}

	// A failed forced reload is reported with the selection error.
	l.set(nil, errors.New("tuf unavailable"))
	_, err = bs.SignContent(context.Background(), testDSSEContent)
	if !errors.Is(err, errSelectingRekorLogs) || !strings.Contains(err.Error(), "tuf unavailable") {
		t.Fatalf("SignContent error = %v, want the selection and reload errors", err)
	}
}

// TestSigningConfigReloadSwitchesFulcio checks that a Fulcio URL changed by a
// reload is used for the next sign, even with a cached certificate.
func TestSigningConfigReloadSwitchesFulcio(t *testing.T) {
	a, b := newCountedSigstore(t), newCountedSigstore(t)
	clock := &testClock{t: time.Now()}
	l := &scriptedLoader{sc: a.config(t)}
	bs := loaderSigner(t, a.fakeSigstore, l, clock)

	mustSign(t, bs)
	mustSign(t, bs)
	l.set(testSigningConfig(t, b.fulcio.URL, a.rekor.URL, a.tsa.URL, time.Now().Add(-time.Hour), time.Time{}), nil)
	clock.advance(time.Hour)
	mustSign(t, bs)
	mustSign(t, bs)
	if got, want := [2]int32{a.fulcioHits.n.Load(), b.fulcioHits.n.Load()}, [2]int32{1, 1}; got != want {
		t.Errorf("Fulcio requests (old, new) = %v, want %v", got, want)
	}
}

// TestSigningConfigReloadsForCertificateRequests checks that a certificate
// request alone, as LegacySigner and signerIdentity make, reloads a stale
// config and follows a Fulcio change.
func TestSigningConfigReloadsForCertificateRequests(t *testing.T) {
	a, b := newCountedSigstore(t), newCountedSigstore(t)
	clock := &testClock{t: time.Now()}
	l := &scriptedLoader{sc: a.config(t)}
	bs := loaderSigner(t, a.fakeSigstore, l, clock)

	l.set(testSigningConfig(t, b.fulcio.URL, a.rekor.URL, a.tsa.URL, time.Now().Add(-time.Hour), time.Time{}), nil)
	clock.advance(time.Hour)
	if _, err := bs.signerIdentity(context.Background()); err != nil {
		t.Fatalf("signerIdentity: %v", err)
	}
	if got := l.count(); got != 2 {
		t.Errorf("loads = %d, want 2", got)
	}
	if got, want := [2]int32{a.fulcioHits.n.Load(), b.fulcioHits.n.Load()}, [2]int32{0, 1}; got != want {
		t.Errorf("Fulcio requests (old, new) = %v, want %v", got, want)
	}
}

// TestSigningConfigRejectsEmptiedReload checks that a reload dropping every
// URL of a service the current config has keeps the last good config.
func TestSigningConfigRejectsEmptiedReload(t *testing.T) {
	a := newCountedSigstore(t)
	clock := &testClock{t: time.Now()}
	l := &scriptedLoader{sc: a.config(t)}
	bs := loaderSigner(t, a.fakeSigstore, l, clock)

	start := time.Now().Add(-time.Hour)
	svc := []root.Service{{URL: a.rekor.URL, MajorAPIVersion: 2, ValidityPeriodStart: start}}
	anyOne := root.ServiceConfiguration{Selector: prototrustroot.ServiceSelector_ANY}
	noTSA, err := root.NewSigningConfig(root.SigningConfigMediaType02,
		[]root.Service{{URL: a.fulcio.URL, MajorAPIVersion: 1, ValidityPeriodStart: start}}, nil,
		svc, anyOne, nil, anyOne)
	if err != nil {
		t.Fatal(err)
	}
	l.set(noTSA, nil)
	clock.advance(time.Hour)
	mustSign(t, bs)
	if got := l.count(); got != 2 {
		t.Errorf("loads = %d, want 2", got)
	}
	if got := len(bs.scSource.get(context.Background()).TimestampAuthorityURLs()); got != 1 {
		t.Errorf("TSA URLs after a reload without them = %d, want the last good config's 1", got)
	}
}

// TestSigningConfigCancelledReloadDoesNotBackOff checks that a reload cut
// short by its caller's context doesn't delay the next caller's reload.
func TestSigningConfigCancelledReloadDoesNotBackOff(t *testing.T) {
	a := newCountedSigstore(t)
	clock := &testClock{t: time.Now()}
	l := &scriptedLoader{sc: a.config(t)}
	bs := loaderSigner(t, a.fakeSigstore, l, clock)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	l.set(nil, context.Canceled)
	clock.advance(time.Hour)
	bs.scSource.get(ctx)
	l.set(a.config(t), nil)
	bs.scSource.get(context.Background())
	if got := l.count(); got != 3 {
		t.Errorf("loads = %d, want 3 (the cancelled one did not back off)", got)
	}
}

func TestWithSigningConfigLoaderOptions(t *testing.T) {
	a := newCountedSigstore(t)
	sc := a.config(t)
	load := func(context.Context) (*root.SigningConfig, error) { return sc, nil }
	for _, tc := range []struct {
		name string
		opts []BundleSignerOption
		want string
	}{
		{"with signing config", []BundleSignerOption{WithSigningConfigLoader(load, time.Hour), WithSigningConfig(sc)}, "can't be combined"},
		{"zero ttl", []BundleSignerOption{WithSigningConfigLoader(load, 0)}, "positive TTL"},
		{"failed load", []BundleSignerOption{WithSigningConfigLoader(func(context.Context) (*root.SigningConfig, error) {
			return nil, errors.New("tuf unavailable")
		}, time.Hour)}, "tuf unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewBundleSigner(staticOIDC("x"), append(tc.opts, WithTrustedMaterial(a.vs))...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("NewBundleSigner error = %v, want one containing %q", err, tc.want)
			}
		})
	}
}
