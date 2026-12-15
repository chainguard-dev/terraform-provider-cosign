package secant

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/fulcio"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
)

// SigningConfigLoader returns the current signing config, e.g.
// cosign.SigningConfigRekorV2 wrapped to take a context.
type SigningConfigLoader func(context.Context) (*root.SigningConfig, error)

// WithSigningConfigLoader has the BundleSigner load its signing config with
// load at construction and again once ttl has passed since the last load, so
// a Rekor shard, timestamp authority or Fulcio rotation published in TUF
// reaches a long-lived process without a restart. A failed reload keeps the
// last good config and is retried after signingConfigRetryInterval (or ttl,
// if shorter). A sign that finds no valid Rekor log in the config reloads it
// at once and tries again.
//
// Unless WithCertificateProvider is also given, the Fulcio instance is
// selected from the current config on each certificate request, and a change
// of instance starts a fresh certificate cache.
//
// The trusted root is not reloaded here, so a rotation that brings a new
// Fulcio CA, timestamp authority or Rekor key signs only once the trusted
// material covers it; until then signing fails closed. The default
// cosign.TrustedRoot refreshes from TUF every 24 hours.
//
// It can't be combined with WithSigningConfig.
func WithSigningConfigLoader(load SigningConfigLoader, ttl time.Duration) BundleSignerOption {
	return func(c *bundleSignerConfig) {
		c.loader = load
		c.loaderTTL = ttl
	}
}

// withClock overrides the clock that times signing config reloads and selects
// the Fulcio instance. A test seam.
func withClock(now func() time.Time) BundleSignerOption {
	return func(c *bundleSignerConfig) { c.now = now }
}

// signingConfigRetryInterval is how long a signingConfigSource waits after a
// failed reload before trying again, so a TUF outage doesn't add a fetch to
// every sign.
var signingConfigRetryInterval = time.Minute

// errSelectingRekorLogs marks a sign that found no valid Rekor log in the
// signing config, which a reload may fix.
var errSelectingRekorLogs = errors.New("selecting rekor logs")

// signingConfigSource holds the signing config of a BundleSigner made with
// WithSigningConfigLoader and reloads it when it goes stale.
type signingConfigSource struct {
	load      SigningConfigLoader
	ttl       time.Duration
	now       func() time.Time
	transport http.RoundTripper
	userAgent string

	// loading admits one reload at a time. It is a channel rather than a
	// mutex so a forced reload can give up when its context ends.
	loading chan struct{}

	mu       sync.Mutex
	sc       *root.SigningConfig
	loads    int       // successful loads, so a forced reload can tell one happened while it waited
	nextLoad time.Time // when get next reloads

	// The Fulcio client and certificate cache for the instance at
	// fulcioURL, used when the BundleSigner has no WithCertificateProvider.
	fulcioURL string
	certs     sign.CertificateProvider
}

var _ sign.CertificateProvider = (*signingConfigSource)(nil)

// newSigningConfigSource loads the first signing config, failing if it can't.
func newSigningConfigSource(ctx context.Context, load SigningConfigLoader, ttl time.Duration, now func() time.Time, transport http.RoundTripper, userAgent string) (*signingConfigSource, error) {
	if now == nil {
		now = time.Now
	}
	s := &signingConfigSource{
		load:      load,
		ttl:       ttl,
		now:       now,
		transport: transport,
		userAgent: userAgent,
		loading:   make(chan struct{}, 1),
	}
	sc, err := load(ctx)
	if err != nil {
		return nil, err
	}
	if sc == nil {
		return nil, errors.New("signing config loader returned no config")
	}
	s.sc, s.loads, s.nextLoad = sc, 1, now().Add(ttl)
	return s, nil
}

// get returns the current signing config, reloading it first if it is due.
// While another caller reloads, get returns the config it has rather than
// wait.
func (s *signingConfigSource) get(ctx context.Context) *root.SigningConfig {
	s.mu.Lock()
	sc, due := s.sc, !s.now().Before(s.nextLoad)
	s.mu.Unlock()
	if !due {
		return sc
	}
	select {
	case s.loading <- struct{}{}:
	default:
		return sc
	}
	defer func() { <-s.loading }()
	s.mu.Lock()
	due = !s.now().Before(s.nextLoad)
	s.mu.Unlock()
	if due {
		_ = s.reloadLocked(ctx)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sc
}

// refresh reloads the signing config now, unless another reload succeeded
// while it waited for its turn, and reports whether the config it returns
// differs from the one the caller had.
func (s *signingConfigSource) refresh(ctx context.Context) (bool, error) {
	s.mu.Lock()
	loads := s.loads
	s.mu.Unlock()
	select {
	case s.loading <- struct{}{}:
	case <-ctx.Done():
		return false, ctx.Err()
	}
	defer func() { <-s.loading }()
	s.mu.Lock()
	changed := s.loads != loads
	s.mu.Unlock()
	if changed {
		return true, nil
	}
	if err := s.reloadLocked(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// reloadLocked loads the signing config and stores it, or on failure keeps
// the current one and schedules a retry. The caller holds s.loading.
func (s *signingConfigSource) reloadLocked(ctx context.Context) error {
	sc, err := s.load(ctx)
	if err == nil && sc == nil {
		err = errors.New("signing config loader returned no config")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		err = checkReloaded(s.sc, sc)
	}
	if err != nil {
		// A load cut short by the caller's context says nothing about
		// TUF, so the next caller may try again at once.
		if ctx.Err() == nil {
			s.nextLoad = s.now().Add(min(signingConfigRetryInterval, s.ttl))
		}
		return fmt.Errorf("reloading signing config: %w", err)
	}
	s.sc, s.loads, s.nextLoad = sc, s.loads+1, s.now().Add(s.ttl)
	return nil
}

// checkReloaded rejects a reloaded config that drops every Fulcio, Rekor or
// timestamp authority URL that the current one had, which would fail every
// certificate request or silently sign without a log or timestamp.
func checkReloaded(cur, next *root.SigningConfig) error {
	for _, c := range []struct {
		name      string
		cur, next int
	}{
		{"fulcio", len(cur.FulcioCertificateAuthorityURLs()), len(next.FulcioCertificateAuthorityURLs())},
		{"rekor", len(cur.RekorLogURLs()), len(next.RekorLogURLs())},
		{"timestamp authority", len(cur.TimestampAuthorityURLs()), len(next.TimestampAuthorityURLs())},
	} {
		if c.cur > 0 && c.next == 0 {
			return fmt.Errorf("reloaded signing config has no %s URLs", c.name)
		}
	}
	return nil
}

// fulcioProvider returns the caching Fulcio client for the instance selected
// from sc, starting a new one when it changed.
func (s *signingConfigSource) fulcioProvider(sc *root.SigningConfig) (sign.CertificateProvider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	url, err := fulcio.SelectURL(sc, s.now())
	if err != nil {
		return nil, err
	}
	if url != s.fulcioURL || s.certs == nil {
		s.fulcioURL = url
		s.certs = fulcio.NewCachingCertProvider(fulcio.NewCertProviderForURL(url, s.transport, fulcio.WithUserAgent(s.userAgent)))
	}
	return s.certs, nil
}

// GetCertificate gets a certificate from the Fulcio instance in the current
// signing config, reloading it first if it is due. BundleSigner uses the
// source as its certificate provider when it has no WithCertificateProvider,
// so LegacySigner shares it too and follows a Fulcio rotation without
// SignContent being called.
func (s *signingConfigSource) GetCertificate(ctx context.Context, keypair sign.Keypair, opts *sign.CertificateProviderOptions) ([]byte, error) {
	p, err := s.fulcioProvider(s.get(ctx))
	if err != nil {
		return nil, err
	}
	return p.GetCertificate(ctx, keypair, opts)
}
