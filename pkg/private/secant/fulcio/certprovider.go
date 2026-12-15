package fulcio

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/phase"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
)

var _ sign.CertificateProvider = (*CachingCertProvider)(nil)

// Option customizes the Fulcio client made by NewCertProvider and
// NewCertProviderForURL.
type Option func(*certProviderOptions)

type certProviderOptions struct {
	userAgent string
}

// WithUserAgent puts ua in front of sigstore-go's own User-Agent on each
// request to Fulcio. An empty ua leaves requests unchanged.
func WithUserAgent(ua string) Option {
	return func(o *certProviderOptions) { o.userAgent = ua }
}

// NewCertProvider returns a sigstore-go Fulcio client for the Fulcio instance
// selected from sc, configured as cosign configures it for bundle signing
// except that it retries transient failures three times instead of once, and
// sending requests through transport (http.DefaultTransport if nil).
func NewCertProvider(sc *root.SigningConfig, transport http.RoundTripper, opts ...Option) (sign.CertificateProvider, error) {
	url, err := SelectURL(sc, time.Now())
	if err != nil {
		return nil, err
	}
	return NewCertProviderForURL(url, transport, opts...), nil
}

// SelectURL returns the URL of the Fulcio instance that sc selects at now.
func SelectURL(sc *root.SigningConfig, now time.Time) (string, error) {
	if len(sc.FulcioCertificateAuthorityURLs()) == 0 {
		return "", errors.New("no fulcio URLs provided in signing config")
	}
	svc, err := root.SelectService(sc.FulcioCertificateAuthorityURLs(), sign.FulcioAPIVersions, now)
	if err != nil {
		return "", fmt.Errorf("selecting fulcio service: %w", err)
	}
	return svc.URL, nil
}

// NewCertProviderForURL is NewCertProvider for the Fulcio instance at url.
func NewCertProviderForURL(url string, transport http.RoundTripper, opts ...Option) sign.CertificateProvider {
	var o certProviderOptions
	for _, opt := range opts {
		opt(&o)
	}
	return sign.NewFulcio(&sign.FulcioOptions{
		BaseURL:   url,
		Timeout:   30 * time.Second,
		Retries:   3,
		Transport: transport,
		UserAgent: o.userAgent,
	})
}

// CachingCertProvider is a sign.CertificateProvider that caches the
// certificates of an inner provider (normally Fulcio) until they near expiry.
//
// Certificates are cached per identity (the issuer and subject of the ID
// token in the request) and per public key, so one CachingCertProvider is safe
// to use for callers that sign as many identities, and to share across
// keypairs. Concurrent requests for one identity and key coalesce onto a
// single fetch, without blocking requests for others.
//
// The identity is read from the token without verifying it, and a cache hit
// returns a certificate without Fulcio seeing the token. CachingCertProvider
// therefore trusts its caller to pass tokens from a trusted, in-process OIDC
// provider, as BundleSigner does; don't pass it tokens from untrusted callers.
type CachingCertProvider struct {
	inner sign.CertificateProvider
	certs certCache[[]byte]
}

// certKey identifies a cached certificate: the issuer and subject of the ID
// token it was requested with, and the public key it binds.
type certKey struct {
	issuer, subject, publicKey string
}

// NewCachingCertProvider returns a CachingCertProvider over inner.
func NewCachingCertProvider(inner sign.CertificateProvider) *CachingCertProvider {
	return &CachingCertProvider{inner: inner, certs: newCertCache[[]byte]()}
}

// GetCertificate returns a certificate for keypair, issued to the identity of
// opts.IDToken, from the cache when it has one that isn't nearing expiry.
func (c *CachingCertProvider) GetCertificate(ctx context.Context, keypair sign.Keypair, opts *sign.CertificateProviderOptions) ([]byte, error) {
	if opts == nil || opts.IDToken == "" {
		return nil, errors.New("fetching certificate requires IDToken to be set")
	}
	key, err := tokenIdentity(opts.IDToken)
	if err != nil {
		return nil, err
	}
	if key.publicKey, err = keypair.GetPublicKeyPem(); err != nil {
		return nil, fmt.Errorf("getting public key: %w", err)
	}
	return c.certs.get(ctx, key, func(ctx context.Context) ([]byte, time.Time, error) {
		return c.fetch(ctx, keypair, opts)
	})
}

// fetch gets a new certificate from the inner provider and parses its expiry.
func (c *CachingCertProvider) fetch(ctx context.Context, keypair sign.Keypair, opts *sign.CertificateProviderOptions) ([]byte, time.Time, error) {
	certCtx, certDone := phase.StartSpan(ctx, phase.Fulcio)
	der, err := c.inner.GetCertificate(certCtx, keypair, opts)
	certDone(err)
	if err != nil {
		return nil, time.Time{}, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("parsing certificate: %w", err)
	}
	return der, cert.NotAfter, nil
}

// certCache caches one certificate per certKey until it nears expiry. V is
// whatever form the caller keeps a certificate in. Concurrent requests for
// one key coalesce onto a single fetch, without blocking requests for other
// keys, and expired entries are pruned as the cache is used. CachingCertProvider
// and SignerVerifier each own one, keyed by identity; only the former also
// keys by public key.
type certCache[V any] struct {
	mu      sync.Mutex // guards entries and every entry in it
	entries map[certKey]*certEntry[V]
}

type certEntry[V any] struct {
	cert     V
	notAfter time.Time // Zero until the first fetch succeeds

	// refreshing is non-nil while one caller fetches a new cert for this
	// key, and is closed when that fetch finishes.
	refreshing chan struct{}
}

func newCertCache[V any]() certCache[V] {
	return certCache[V]{entries: map[certKey]*certEntry[V]{}}
}

// needsRefresh reports whether the cached cert is missing or nearing expiry
// (within 30 seconds, matching gitsign's clock skew buffer).
func (e *certEntry[V]) needsRefresh() bool {
	return time.Now().Add(30 * time.Second).After(e.notAfter)
}

// get returns the cert cached for key, calling fetch for a new one, with its
// expiry, when there is none or it is nearing expiry.
func (c *certCache[V]) get(ctx context.Context, key certKey, fetch func(context.Context) (V, time.Time, error)) (V, error) {
	// The first caller to see a stale cert fetches a new one while the
	// others wait on its refreshing channel. c.mu is never held across the
	// fetch, so one identity's refresh doesn't block requests for others.
	c.mu.Lock()
	for {
		// Look the entry up on every pass: a failed refresh leaves an empty
		// entry that another caller may prune while this one waits.
		e := c.entryLocked(key)
		if !e.needsRefresh() {
			cert := e.cert
			c.mu.Unlock()
			return cert, nil
		}

		if e.refreshing == nil {
			done := make(chan struct{})
			e.refreshing = done
			c.mu.Unlock()

			cert, notAfter, err := fetch(ctx)

			c.mu.Lock()
			if err == nil {
				e.cert, e.notAfter = cert, notAfter
			}
			e.refreshing = nil
			close(done)
			c.mu.Unlock()
			return cert, err
		}

		refreshing := e.refreshing
		c.mu.Unlock()
		waitDone := phase.Start(ctx, phase.FulcioWait)
		select {
		case <-refreshing:
			waitDone(nil)
		case <-ctx.Done():
			waitDone(nil)
			var zero V
			return zero, ctx.Err()
		}
		c.mu.Lock()
	}
}

// entryLocked returns the cache entry for key, creating it if needed, after
// pruning entries whose certs have expired so the cache doesn't grow without
// bound across identities. Entries with a refresh in flight are kept.
// Must be called with c.mu held.
func (c *certCache[V]) entryLocked(key certKey) *certEntry[V] {
	for k, e := range c.entries {
		if e.refreshing == nil && e.needsRefresh() {
			delete(c.entries, k)
		}
	}
	e, ok := c.entries[key]
	if !ok {
		e = &certEntry[V]{}
		c.entries[key] = e
	}
	return e
}

// tokenIdentity returns a certKey holding the issuer and subject of a JWT,
// read without verifying it, the same way mono's legacy apkauth signer keys
// its certs. See the SignerVerifier doc for what that asks of the provider.
func tokenIdentity(idToken string) (certKey, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return certKey{}, errors.New("ID token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return certKey{}, fmt.Errorf("decoding ID token payload: %w", err)
	}
	var claims struct {
		Issuer  string `json:"iss"`
		Subject string `json:"sub"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return certKey{}, fmt.Errorf("parsing ID token claims: %w", err)
	}
	if claims.Issuer == "" || claims.Subject == "" {
		return certKey{}, errors.New("ID token is missing iss or sub")
	}
	return certKey{issuer: claims.Issuer, subject: claims.Subject}, nil
}
