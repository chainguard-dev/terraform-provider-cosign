package secant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/fulcio"
	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/phase"
	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/types"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	ggcrtypes "github.com/google/go-containerregistry/pkg/v1/types"
	intotov1 "github.com/in-toto/attestation/go/v1"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	"github.com/sigstore/cosign/v3/pkg/oci"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/cosign/v3/pkg/oci/walk"
	ctypes "github.com/sigstore/cosign/v3/pkg/types"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore/pkg/httpretry"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

// BundleSigner holds the materials needed for the cosign v3 bundle signing path.
// The ephemeral keypair, ECDSA P-256 with SHA-256 unless WithSigningAlgorithm
// picks another, is generated once and reused across all operations.
// Fulcio certificates come from a sign.CertificateProvider, by default a
// fulcio.CachingCertProvider that caches them per OIDC identity until they
// near expiry. Every sign asks the OIDC provider for a token, so a
// BundleSigner whose provider returns tokens for different identities (e.g.
// per-org scopes picked from the request context) always signs with a cert for
// the current request's identity.
type BundleSigner struct {
	oidc            fulcio.OIDCProvider
	signingConfig   *root.SigningConfig
	trustedMaterial root.TrustedMaterial
	keypair         sign.Keypair
	certs           sign.CertificateProvider
	transport       http.RoundTripper

	// legacyKeypair is the ECDSA P-256 keypair LegacySigner signs with:
	// keypair itself when that is P-256, otherwise one of its own (see
	// LegacySigner).
	legacyKeypair sign.Keypair

	// rekorV2Header, if its value is set, goes on every request to a
	// Rekor v2 log (see WithRekorV2Header).
	rekorV2Header headerField

	// tsaHeader, if its value is set, goes on every request to a timestamp
	// authority (see WithTSAHeader).
	tsaHeader headerField

	// userAgent goes in front of sigstore-go's User-Agent on Fulcio,
	// timestamp authority and Rekor requests (see WithUserAgent).
	userAgent string

	// scSource, if set, supplies the signing config in place of
	// signingConfig (see WithSigningConfigLoader).
	scSource *signingConfigSource
}

// BundleSignerOption customizes a BundleSigner at construction.
type BundleSignerOption func(*bundleSignerConfig)

type bundleSignerConfig struct {
	signingConfig   *root.SigningConfig
	trustedMaterial root.TrustedMaterial
	certs           sign.CertificateProvider
	transport       http.RoundTripper
	rekorV2Header   headerField
	tsaHeader       headerField
	userAgent       string
	algorithm       protocommon.PublicKeyDetails
	loader          SigningConfigLoader
	loaderTTL       time.Duration
	now             func() time.Time
}

// WithSigningConfig overrides the SigningConfig that would otherwise be loaded
// from the public TUF root. Useful when the desired Fulcio/Rekor topology is
// not yet reflected in TUF (e.g. piloting a Rekor v2 instance).
func WithSigningConfig(sc *root.SigningConfig) BundleSignerOption {
	return func(c *bundleSignerConfig) { c.signingConfig = sc }
}

// WithSigningAlgorithm sets the algorithm of the ephemeral keypair bundles
// are signed with, in place of ECDSA P-256 with SHA-256. Pick one that every
// transparency log in the SigningConfig accepts: Rekor v1 checks DSSE
// envelopes with SHA-256 whatever the key, so it can't log a bundle signed
// with ECDSA P-384 and SHA-384, while Rekor v2 can.
func WithSigningAlgorithm(alg protocommon.PublicKeyDetails) BundleSignerOption {
	return func(c *bundleSignerConfig) { c.algorithm = alg }
}

// WithTrustedMaterial overrides the TrustedRoot that would otherwise be loaded
// from the public TUF root. Primarily a test seam.
func WithTrustedMaterial(tm root.TrustedMaterial) BundleSignerOption {
	return func(c *bundleSignerConfig) { c.trustedMaterial = tm }
}

// WithCertificateProvider overrides where signing certificates come from. It
// is called on every sign with the BundleSigner's keypair and the current ID
// token, so it must cache certificates itself and return one issued to that
// token's identity. The default is a fulcio.CachingCertProvider over the
// Fulcio instance in the SigningConfig.
func WithCertificateProvider(p sign.CertificateProvider) BundleSignerOption {
	return func(c *bundleSignerConfig) { c.certs = p }
}

// WithTransport sets the transport for the Fulcio, timestamp authority and
// Rekor v2 requests made while signing, in place of http.DefaultTransport.
// Each request carries the context passed to the signing call, so a tracing
// transport records it under the caller's span. A certificate provider set
// with WithCertificateProvider makes its own requests and ignores this.
func WithTransport(rt http.RoundTripper) BundleSignerOption {
	return func(c *bundleSignerConfig) { c.transport = rt }
}

// WithRekorV2Header sets the header name to value on each request to a Rekor
// v2 log while signing, such as a token that exempts the caller from the
// log's rate limits. Requests to Rekor v1 logs, Fulcio and timestamp
// authorities, and to any host other than the log's own (after a redirect),
// go out without it. An empty value leaves requests unchanged.
func WithRekorV2Header(name, value string) BundleSignerOption {
	return func(c *bundleSignerConfig) {
		if value != "" {
			c.rekorV2Header = headerField{name: name, value: value}
		}
	}
}

// WithTSAHeader sets the header name to value on each request to a timestamp
// authority while signing, such as a token that exempts the caller from the
// authority's rate limits. Requests to Fulcio and Rekor logs, and to any host
// other than the authority's own (after a redirect), go out without it. An
// empty value leaves requests unchanged.
func WithTSAHeader(name, value string) BundleSignerOption {
	return func(c *bundleSignerConfig) {
		if value != "" {
			c.tsaHeader = headerField{name: name, value: value}
		}
	}
}

// WithUserAgent puts ua in front of sigstore-go's own User-Agent
// ("sigstore-go/<version>") on each Fulcio, timestamp authority and Rekor
// request made while signing. An empty ua leaves requests unchanged. A
// certificate provider set with WithCertificateProvider makes its own
// requests and ignores this.
func WithUserAgent(ua string) BundleSignerOption {
	return func(c *bundleSignerConfig) { c.userAgent = ua }
}

// NewBundleSigner loads SigningConfig and TrustedMaterial from TUF (unless
// overridden via options) and generates an ephemeral keypair for signing.
func NewBundleSigner(oidc fulcio.OIDCProvider, opts ...BundleSignerOption) (*BundleSigner, error) {
	cfg := &bundleSignerConfig{}
	for _, opt := range opts {
		opt(cfg)
	}
	var scSource *signingConfigSource
	if cfg.loader != nil {
		if cfg.signingConfig != nil {
			return nil, errors.New("WithSigningConfig and WithSigningConfigLoader can't be combined")
		}
		if cfg.loaderTTL <= 0 {
			return nil, errors.New("WithSigningConfigLoader needs a positive TTL")
		}
		var err error
		scSource, err = newSigningConfigSource(context.Background(), cfg.loader, cfg.loaderTTL, cfg.now, cfg.transport, cfg.userAgent)
		if err != nil {
			return nil, fmt.Errorf("loading signing config: %w", err)
		}
		cfg.signingConfig = scSource.sc
	}
	if cfg.signingConfig == nil {
		sc, err := cosign.SigningConfig()
		if err != nil {
			return nil, fmt.Errorf("loading signing config from TUF: %w", err)
		}
		cfg.signingConfig = sc
	}
	if cfg.trustedMaterial == nil {
		tr, err := cosign.TrustedRoot()
		if err != nil {
			return nil, fmt.Errorf("loading trusted root from TUF: %w", err)
		}
		cfg.trustedMaterial = tr
	}
	if cfg.certs == nil && scSource != nil {
		if _, err := scSource.fulcioProvider(scSource.sc); err != nil {
			return nil, fmt.Errorf("creating fulcio client: %w", err)
		}
		cfg.certs = scSource
	}
	if cfg.certs == nil {
		inner, err := fulcio.NewCertProvider(cfg.signingConfig, cfg.transport, fulcio.WithUserAgent(cfg.userAgent))
		if err != nil {
			return nil, fmt.Errorf("creating fulcio client: %w", err)
		}
		cfg.certs = fulcio.NewCachingCertProvider(inner)
	}
	if cfg.algorithm == protocommon.PublicKeyDetails_PUBLIC_KEY_DETAILS_UNSPECIFIED {
		cfg.algorithm = protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256
	}
	keypair, err := sign.NewEphemeralKeypair(&sign.EphemeralKeypairOptions{Algorithm: cfg.algorithm})
	if err != nil {
		return nil, fmt.Errorf("generating ephemeral keypair: %w", err)
	}
	var legacyKeypair sign.Keypair = keypair
	if cfg.algorithm != protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256 {
		legacyKeypair, err = sign.NewEphemeralKeypair(&sign.EphemeralKeypairOptions{
			Algorithm: protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256,
		})
		if err != nil {
			return nil, fmt.Errorf("generating ephemeral legacy keypair: %w", err)
		}
	}
	return &BundleSigner{
		oidc:            oidc,
		signingConfig:   cfg.signingConfig,
		trustedMaterial: cfg.trustedMaterial,
		keypair:         keypair,
		legacyKeypair:   legacyKeypair,
		certs:           cfg.certs,
		transport:       cfg.transport,
		rekorV2Header:   cfg.rekorV2Header,
		tsaHeader:       cfg.tsaHeader,
		userAgent:       cfg.userAgent,
		scSource:        scSource,
	}, nil
}

// LegacySigner returns a legacy-format signer that shares this BundleSigner's
// certificate provider and OIDC provider, with the chain of its signatures
// built from the BundleSigner's TrustedMaterial (see fulcio.NewSharedSigner).
//
// Legacy signatures are always ECDSA P-256 with SHA-256: released cosign
// verifies them with SHA-256 whatever the key, and Rekor v1 refuses, say, a
// P-384 key with a SHA-256 digest. With the default signing algorithm it
// shares the BundleSigner's keypair too, so a caller signing both formats
// gets one Fulcio certificate per identity and expiry window, carried by
// both. With another (see WithSigningAlgorithm) it signs with a P-256
// keypair of its own, and gets a certificate of its own.
func (bs *BundleSigner) LegacySigner() (*fulcio.SignerVerifier, error) {
	return fulcio.NewSharedSigner(bs.oidc, bs.legacyKeypair, bs.certs, bs.trustedMaterial)
}

// SignContent creates a protobuf bundle by signing the given content with a
// certificate for the identity of the OIDC provider's current token. The
// certificate provider caches certificates, so steady-state signs skip Fulcio.
//
// A sign that fails with a transient error (see isTransientSignError) is
// retried with jittered exponential backoff until ctx is done. sigstore-go
// does not retry Rekor v2 uploads, and a retried upload of the same entry
// can get a 409 Conflict that it doesn't handle, so each attempt signs
// again and uploads a fresh entry.
func (bs *BundleSigner) SignContent(ctx context.Context, content sign.Content) ([]byte, error) {
	var lastErr error
	for attempt := 0; ; attempt++ {
		// Every attempt ends in one transparency-log upload, and the
		// Rekor v2 write client does not retry a 429 — gate it through
		// the Rekor v2 limiter.
		if RekorV2RateLimiter != nil {
			if err := RekorV2RateLimiter.Wait(ctx); err != nil {
				if lastErr != nil {
					// The deadline ran out (or would) before a retry
					// got its turn, so report why the last attempt failed.
					return nil, lastErr
				}
				return nil, fmt.Errorf("waiting for rekor rate limiter: %w", err)
			}
		}
		bundle, err := bs.signContentOnce(ctx, content)
		if err == nil {
			return bundle, nil
		}
		if ctx.Err() != nil {
			// If the deadline ran out during a retry, the last transient
			// error says more than the context error.
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, err
		}
		if !isTransientSignError(err) {
			return nil, err
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return nil, lastErr
		case <-time.After(httpretry.DefaultBackoff(signRetryWaitMin, signRetryWaitMax, attempt, nil)):
		}
	}
}

// Exposed as vars so tests can shrink the delay.
var (
	signRetryWaitMin = time.Second
	signRetryWaitMax = 30 * time.Second
)

func (bs *BundleSigner) signContentOnce(ctx context.Context, content sign.Content) ([]byte, error) {
	// The provider may return tokens for different identities depending on
	// ctx, so the token is fetched per call. Providers cache their tokens,
	// so this is cheap.
	tokenCtx, tokenDone := phase.StartSpan(ctx, phase.OIDCToken)
	idToken, err := bs.oidc.Provide(tokenCtx, "sigstore")
	tokenDone(err)
	if err != nil {
		return nil, fmt.Errorf("retrieving ID token: %w", err)
	}

	bundle, err := bs.signData(ctx, content, idToken)
	if errors.Is(err, errSelectingRekorLogs) && bs.scSource != nil {
		// A rotated Rekor shard may have retired every log in the
		// config. Selection fails before any request, so it is safe to
		// reload the config and sign again.
		if changed, rerr := bs.scSource.refresh(ctx); rerr != nil {
			err = fmt.Errorf("%w (%w)", err, rerr)
		} else if changed {
			bundle, err = bs.signData(ctx, content, idToken)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("signing bundle: %w", err)
	}
	return bundle, nil
}

// signerIdentity returns the identity that SignContent would sign as for ctx,
// read from the certificate the certificate provider returns for the current
// token. The provider caches certificates per identity, so this is the same
// certificate the next SignContent uses and costs no Fulcio request in steady
// state. The keypair is not part of the identity: it is ephemeral per process,
// so comparing keys would re-sign everything after each restart.
func (bs *BundleSigner) signerIdentity(ctx context.Context) (certIdentity, error) {
	idToken, err := bs.oidc.Provide(ctx, "sigstore")
	if err != nil {
		return certIdentity{}, fmt.Errorf("retrieving ID token: %w", err)
	}
	der, err := bs.certs.GetCertificate(ctx, bs.keypair, &sign.CertificateProviderOptions{IDToken: idToken})
	if err != nil {
		return certIdentity{}, fmt.Errorf("getting signing certificate: %w", err)
	}
	return certIdentityFromDER(der)
}

// signStatusError matches the errors that sigstore-go's Fulcio and timestamp
// authority clients and the Rekor v2 write client return for an unexpected
// HTTP status. They carry the status only in their message.
var signStatusError = regexp.MustCompile(`(?:Fulcio returned|timestamp authority returned|unexpected response:) (\d{3})\b`)

// isTransientSignError reports whether err from signing is worth signing
// again for: HTTP 429 or 5xx other than 501 (the statuses sigstore-go's own
// retries cover), a timeout, a dropped or refused connection, or a name
// that did not resolve.
//
// sigstore-go wraps its Fulcio and TSA clients in a retrying transport that
// covers dial failures, but hands the Rekor v2 write client the transport
// as is, so a refused connection or a resolver failure on that leg reaches
// here on the first attempt. A host that is really gone keeps failing until
// ctx ends, the same as one that keeps answering 503.
func isTransientSignError(err error) bool {
	if m := signStatusError.FindStringSubmatch(err.Error()); m != nil {
		code, _ := strconv.Atoi(m[1])
		return code == http.StatusTooManyRequests || (code >= 500 && code != http.StatusNotImplemented)
	}
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return true
	}
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return true
	}
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

// contentSigner is the part of BundleSigner that the bundle signing paths
// consume — the seam that lets tests drive the walk and the per-digest write
// without Fulcio.
type contentSigner interface {
	SignContent(ctx context.Context, content sign.Content) ([]byte, error)
	signerIdentity(ctx context.Context) (certIdentity, error)
}

// certIdentity is the identity a Fulcio certificate was issued to: its
// subject alternative name and the OIDC issuer extension. It is what
// cosign verify --certificate-identity and --certificate-oidc-issuer match.
type certIdentity struct {
	san, issuer string
}

func certIdentityFromDER(der []byte) (certIdentity, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return certIdentity{}, fmt.Errorf("parsing certificate: %w", err)
	}
	summary, err := certificate.SummarizeCertificate(cert)
	if err != nil {
		return certIdentity{}, fmt.Errorf("reading certificate identity: %w", err)
	}
	return certIdentity{san: summary.SubjectAlternativeName, issuer: summary.Issuer}, nil
}

// identityFunc resolves the current signer's identity on first use and
// remembers it, so SKIPSAME asks for it only once a payload matches.
type identityFunc func() (certIdentity, error)

func lazyIdentity(ctx context.Context, signer contentSigner) identityFunc {
	return sync.OnceValues(func() (certIdentity, error) {
		return signer.signerIdentity(ctx)
	})
}

// SignBundle signs container images using the cosign v3 bundle format
// and writes them as OCI referrers. Like the legacy Sign, it signs each
// image and its constituent manifests transitively: an image index and every
// child manifest each get their own sign-predicate bundle referrer, so
// arch-pinned digests verify the same as the index. conflict matches the
// semantics of Sign: APPEND (or empty) always writes, SKIPSAME skips when an
// existing referrer has an identical payload, REPLACE deletes existing
// referrers with matching predicate type before writing.
//
// SignBundle fetches each image to walk it, so every digest in imgs must
// already exist in the registry. Callers that enumerate manifests themselves,
// or that sign concurrently with a push, use SignBundleDigest.
func SignBundle(ctx context.Context, conflict string, annotations map[string]any, signer *BundleSigner, imgs []name.Digest, ropt []remote.Option) error {
	return signBundle(ctx, conflict, annotations, signer, imgs, ropt)
}

func signBundle(ctx context.Context, conflict string, annotations map[string]any, signer contentSigner, imgs []name.Digest, ropt []remote.Option) error {
	opts := []ociremote.Option{ociremote.WithRemoteOptions(ropt...)}

	// A failed delete stops nothing: it is collected, and the walk goes on to
	// the remaining entities and images. Any other failure stops the call.
	var retired []error
	for _, ref := range imgs {
		se, err := ociremote.SignedEntity(ref, opts...)
		if err != nil {
			return mergeErrors(append(retired, fmt.Errorf("accessing entity: %w", err))...)
		}

		if err := walk.SignedEntity(ctx, se, func(ctx context.Context, se oci.SignedEntity) error {
			// The walk yields oci.SignedImage or oci.SignedImageIndex, both
			// Describable, so the referrer subject comes from what the walk
			// already fetched rather than a HEAD per entity.
			describable, ok := se.(partial.Describable)
			if !ok {
				return fmt.Errorf("unexpected signed entity type %T", se)
			}
			subjectDesc, err := partial.Descriptor(describable)
			if err != nil {
				return fmt.Errorf("describing entity: %w", err)
			}
			err = signBundleDigest(ctx, conflict, annotations, signer, ref.Context().Digest(subjectDesc.Digest.String()), *subjectDesc, ropt, opts)
			if isRetireError(err) {
				retired = append(retired, err)
				return nil
			}
			return err
		}); err != nil {
			return mergeErrors(append(retired, fmt.Errorf("recursively signing: %w", err))...)
		}
	}

	return mergeErrors(retired...)
}

// SignBundleDigest signs exactly the given digest with a sign-predicate
// bundle written as an OCI referrer, without recursing into an index's
// children. desc is the subject's full OCI descriptor and is written verbatim
// as the referrer's subject, so the subject manifest is never fetched and
// need not exist in the registry yet. desc must name digest and carry the
// manifest's media type and size: a digest-only descriptor is not a valid OCI
// descriptor, and tools such as oras copy fail on it. conflict has the same
// semantics as SignBundle.
func SignBundleDigest(ctx context.Context, conflict string, annotations map[string]any, signer *BundleSigner, digest name.Digest, desc v1.Descriptor, ropt []remote.Option) error {
	opts := []ociremote.Option{ociremote.WithRemoteOptions(ropt...)}
	return signBundleDigest(ctx, conflict, annotations, signer, digest, desc, ropt, opts)
}

// BundleSubject is one manifest for SignBundleDigests to sign: its digest,
// which also names the repository the referrer is written to, and its full
// OCI descriptor, written verbatim as the referrer's subject. Descriptor must
// name Digest and carry the manifest's media type and size.
type BundleSubject struct {
	Digest     name.Digest
	Descriptor v1.Descriptor
}

// SignBundleDigests signs the given subjects with a single sign-predicate
// statement that names all of them, in the order given, and writes the
// resulting bundle as an OCI referrer of each subject. The whole set costs one
// signature and one transparency-log entry instead of one per subject, and the
// bundle verifies on any of the digests: a verifier accepts an in-toto
// statement when the artifact is among its subjects.
//
// It is meant for manifests that are signed together and for the same reason,
// such as an image index and its per-platform manifests. Everyone who can read
// the signature on one digest learns the others.
//
// Like SignBundleDigest it does not recurse into an index's children and never
// fetches the subjects, so they need not exist in the registry yet. Every
// subject is validated before anything is signed. conflict applies to each
// subject on its own: with SKIPSAME a digest that already carries a sign
// statement naming it is left alone, even when that statement names different
// siblings (see statementCovers), and nothing is signed when that holds for
// all of them. A single subject behaves exactly like SignBundleDigest.
func SignBundleDigests(ctx context.Context, conflict string, annotations map[string]any, signer *BundleSigner, subjects []BundleSubject, ropt []remote.Option) error {
	opts := []ociremote.Option{ociremote.WithRemoteOptions(ropt...)}
	return signBundleStatement(ctx, conflict, annotations, signer, subjects, ropt, opts)
}

// signBundleDigest signs exactly one digest with a sign-predicate bundle,
// applying the conflict policy against its existing referrers. subjectDesc is
// used verbatim as the referrer's subject descriptor; the subject is not read.
func signBundleDigest(ctx context.Context, conflict string, annotations map[string]any, signer contentSigner, digest name.Digest, subjectDesc v1.Descriptor, ropt []remote.Option, opts []ociremote.Option) error {
	return signBundleStatement(ctx, conflict, annotations, signer, []BundleSubject{{Digest: digest, Descriptor: subjectDesc}}, ropt, opts)
}

// signBundleStatement signs one sign-predicate statement naming every subject
// and writes the bundle as a referrer of each subject that the conflict policy
// says needs it. The statement is signed at most once.
func signBundleStatement(ctx context.Context, conflict string, annotations map[string]any, signer contentSigner, subjects []BundleSubject, ropt []remote.Option, opts []ociremote.Option) error {
	if len(subjects) == 0 {
		return nil
	}

	annoStruct, err := structpb.NewStruct(annotations)
	if err != nil {
		return fmt.Errorf("converting annotations to protobuf struct: %w", err)
	}

	descriptors := make([]*intotov1.ResourceDescriptor, len(subjects))
	seen := make(map[string]struct{}, len(subjects))
	for i, s := range subjects {
		h, err := v1.NewHash(s.Digest.DigestStr())
		if err != nil {
			return fmt.Errorf("parsing digest %q: %w", s.Digest.String(), err)
		}
		if _, ok := seen[s.Digest.String()]; ok {
			return fmt.Errorf("digest %q listed more than once", s.Digest.String())
		}
		seen[s.Digest.String()] = struct{}{}
		// Checked here as well as in writeBundleReferrer so that a bad
		// descriptor fails before a signature and its transparency-log entry
		// are spent.
		if err := validateSubjectDescriptor(s.Digest, &s.Descriptor, false); err != nil {
			return err
		}
		descriptors[i] = &intotov1.ResourceDescriptor{
			Digest:      map[string]string{h.Algorithm: h.Hex},
			Annotations: annoStruct,
		}
	}

	statement := &intotov1.Statement{
		Type:          intotov1.StatementTypeUri,
		Subject:       descriptors,
		PredicateType: ctypes.CosignSignPredicateType,
		Predicate:     &structpb.Struct{},
	}

	payload, err := protojson.Marshal(statement)
	if err != nil {
		return fmt.Errorf("marshaling statement: %w", err)
	}

	// Each subject has its own referrers (and, without the native Referrers
	// API, its own fallback-tag index), so the subjects resolve and are
	// written independently of one another. Resolving deletes nothing: a
	// subject's superseded bundles are deleted only once its new bundle is
	// written (see retireSuperseded), so a failed sign or write leaves the
	// previous bundle in place.
	write := make([]bool, len(subjects))
	superseded := make([][]v1.Descriptor, len(subjects))
	identity := lazyIdentity(ctx, signer)
	var resolve errgroup.Group
	for i, s := range subjects {
		resolve.Go(func() error {
			shouldWrite, stale, err := resolveBundleConflict(s.Digest, ctypes.CosignSignPredicateType, payload, conflict, identity, ropt, opts)
			if err != nil {
				return fmt.Errorf("resolving conflict for %q: %w", s.Digest.String(), err)
			}
			write[i], superseded[i] = shouldWrite, stale
			return nil
		})
	}
	if err := resolve.Wait(); err != nil {
		return err
	}

	var bundleBytes []byte
	if slices.Contains(write, true) {
		content := &sign.DSSEData{
			Data:        payload,
			PayloadType: ctypes.IntotoPayloadType,
		}
		bundleBytes, err = signer.SignContent(ctx, content)
		if err != nil {
			return fmt.Errorf("signing bundle for %s: %w", describeSignSubjects(subjects), err)
		}
	}

	// Every subject's write runs whatever happens to the others, and each
	// subject's outcome is kept, so that a write failure on one subject is
	// never reported as another's failed delete.
	var writes sync.WaitGroup
	errs := make([]error, len(subjects))
	for i, s := range subjects {
		if !write[i] && len(superseded[i]) == 0 {
			continue
		}
		writes.Go(func() {
			var written *v1.Hash
			if write[i] {
				h, err := writeBundleReferrer(s.Digest, bundleBytes, ctypes.CosignSignPredicateType, &s.Descriptor, false, ropt)
				if err != nil {
					errs[i] = fmt.Errorf("writing sign bundle for %q: %w", s.Digest.String(), err)
					return
				}
				written = &h
			}
			errs[i] = retireSuperseded(s.Digest, superseded[i], written, ropt)
		})
	}
	writes.Wait()
	return mergeErrors(errs...)
}

// describeSignSubjects names the subjects of a sign operation for an error.
func describeSignSubjects(subjects []BundleSubject) string {
	if len(subjects) == 1 {
		return fmt.Sprintf("%q", subjects[0].Digest.String())
	}
	return fmt.Sprintf("%q and %d more", subjects[0].Digest.String(), len(subjects)-1)
}

// AttestBundle creates attestations using the cosign v3 bundle format
// and writes them as OCI referrers. See SignBundle for conflict semantics.
// Statements may carry a verbatim subject descriptor (Statement.SubjectDescriptor)
// for subjects that are absent from the target repository; it must be a full
// OCI descriptor with the subject's media type and size, unless the statement
// is marked Synthetic, which allows size 0 for a subject that exists in no
// registry.
//
// Statements for different subjects that share a byte-identical Payload are one
// multi-subject statement (see NewMultiSubjectStatements): it is signed once
// and the bundle is written as a referrer of each of those subjects.
func AttestBundle(ctx context.Context, conflict string, statements []*types.Statement, signer *BundleSigner, ropt []remote.Option) error {
	return attestBundle(ctx, conflict, statements, signer, ropt)
}

// attestBundle is AttestBundle over the contentSigner seam, so tests can drive
// it without Fulcio or Rekor.
//
// Statements are handled per subject. On a registry without the native
// Referrers API every referrer write for a subject rewrites the same
// client-maintained sha256-<subject> fallback-tag index with an unconditional
// read, modify and write (go-containerregistry does so on each remote.Put of a
// manifest with a subject, and pruneFallbackReferrers does so too), so two
// writers for one subject can drop each other's entries. Different subjects
// share no such state and are handled concurrently. Within a subject only
// signing, which is where the network time goes (TSA and Rekor v2 inside
// sign.Bundle), runs concurrently; see attestBundleSubject. AttestConcurrency
// bounds the signatures in flight across the whole call, the subjects handled
// at once, and the signing workers of each subject.
func attestBundle(ctx context.Context, conflict string, statements []*types.Statement, signer contentSigner, ropt []remote.Option) error {
	if len(statements) == 0 {
		return nil
	}

	// A bad descriptor fails here, before anything is signed, rather than in
	// writeBundleReferrer after its signature is in the transparency log.
	for _, stmt := range statements {
		if stmt.SubjectDescriptor == nil {
			if stmt.Synthetic {
				return fmt.Errorf("synthetic statement for %q has no subject descriptor", stmt.Digest.String())
			}
			continue
		}
		if err := validateSubjectDescriptor(stmt.Digest, stmt.SubjectDescriptor, stmt.Synthetic); err != nil {
			return err
		}
	}

	ociOpts := []ociremote.Option{ociremote.WithRemoteOptions(ropt...)}

	// Group by subject, keeping the order in which each subject first appears.
	var subjects []string
	groups := map[string][]*types.Statement{}
	for _, stmt := range statements {
		key := stmt.Digest.String()
		if _, ok := groups[key]; !ok {
			subjects = append(subjects, key)
		}
		groups[key] = append(groups[key], stmt)
	}

	shared := newSharedSigner(signer, attestConcurrencyLimit())
	identity := lazyIdentity(ctx, signer)
	// A subject whose only failures are deletes returns nil to the group, so it
	// neither cancels the others nor keeps queued subjects from starting. Its
	// failed deletes are kept and reported once the group is done.
	retired := make([]error, len(subjects))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(attestConcurrencyLimit())
	for i, key := range subjects {
		g.Go(func() error {
			// Subjects queued behind the limit do not start once another has
			// failed or the call is cancelled.
			if err := gctx.Err(); err != nil {
				return err
			}
			err := attestBundleSubject(gctx, conflict, groups[key], shared, identity, ropt, ociOpts)
			if isRetireError(err) {
				retired[i] = err
				return nil
			}
			return err
		})
	}
	err := g.Wait()
	return mergeErrors(append([]error{err}, retired...)...)
}

// sharedSigner signs each distinct payload once for all the subjects of one
// AttestBundle call that carry it, and bounds the signatures in flight.
//
// A payload shared between subjects is a multi-subject statement, which needs
// a single signature (and a single transparency-log entry) however many
// subjects it is attached to. Two statements with the same payload on one
// subject are a different thing — duplicates that APPEND writes separately —
// so signatures are keyed by the payload and by how many times it has already
// occurred within the subject.
type sharedSigner struct {
	inner contentSigner
	sem   chan struct{}

	mu    sync.Mutex
	calls map[sharedSignKey]*sharedSignCall
}

type sharedSignKey struct {
	payload    [sha256.Size]byte
	occurrence int
}

type sharedSignCall struct {
	done   chan struct{}
	bundle []byte
	err    error
}

func newSharedSigner(inner contentSigner, limit int) *sharedSigner {
	return &sharedSigner{
		inner: inner,
		sem:   make(chan struct{}, limit),
		calls: map[sharedSignKey]*sharedSignCall{},
	}
}

// sign returns the bundle for payload, signing it unless another subject's
// statement with the same payload and occurrence already has or is doing so.
func (s *sharedSigner) sign(ctx context.Context, payload []byte, occurrence int) ([]byte, error) {
	key := sharedSignKey{payload: sha256.Sum256(payload), occurrence: occurrence}

	s.mu.Lock()
	call, ok := s.calls[key]
	if !ok {
		call = &sharedSignCall{done: make(chan struct{})}
		s.calls[key] = call
	}
	s.mu.Unlock()

	if ok {
		select {
		case <-call.done:
			return call.bundle, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	defer close(call.done)
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	case <-ctx.Done():
		call.err = ctx.Err()
		return nil, call.err
	}
	// A slot freed by cancellation is as ready as the cancellation itself, and
	// select picks between them at random. Do not start a signature then.
	if err := ctx.Err(); err != nil {
		call.err = err
		return nil, call.err
	}
	call.bundle, call.err = s.inner.SignContent(ctx, &sign.DSSEData{
		Data:        payload,
		PayloadType: ctypes.IntotoPayloadType,
	})
	return call.bundle, call.err
}

// attestBundleSubject attests the statements of one subject in three passes:
// it resolves conflicts one statement at a time against a single listing of
// the subject's referrers, signs the statements that still need writing with
// bounded overlap (see AttestConcurrency), and then writes the referrers one
// at a time in statement order.
func attestBundleSubject(ctx context.Context, conflict string, statements []*types.Statement, signer *sharedSigner, identity identityFunc, ropt []remote.Option, ociOpts []ociremote.Option) error {
	subject := statements[0].Digest

	predicateTypes := make([]string, len(statements))
	for i, stmt := range statements {
		predicateType, err := parsePredicateType(stmt.Type)
		if err != nil {
			return err
		}
		predicateTypes[i] = predicateType
	}

	// Resolving deletes nothing. A statement's superseded bundles are deleted
	// only once its new bundle is written, so a failed sign or write leaves
	// the previous bundle in place.
	write := make([]bool, len(statements))
	superseded := make([][]v1.Descriptor, len(statements))
	switch conflict {
	case "", Append:
		for i := range write {
			write[i] = true
		}
	case SkipSame, Replace:
		// Two statements of one predicate type would have to resolve against
		// each other's write, which a single listing cannot see. The legacy
		// path rejects this too (see newStatements).
		seen := map[string]int{}
		for _, predicateType := range predicateTypes {
			seen[predicateType]++
		}
		for _, predicateType := range predicateTypes {
			if n := seen[predicateType]; n != 1 {
				return fmt.Errorf("expected 1 statement per predicateType, saw %d for %q", n, predicateType)
			}
		}

		existing, missing, err := listBundleReferrers(subject, ociOpts, ropt)
		if err != nil {
			return fmt.Errorf("resolving conflict for %q: %w", subject.String(), err)
		}
		var allSuperseded []v1.Descriptor
		for i, stmt := range statements {
			shouldWrite, stale, err := supersedeBundleReferrers(subject, stmt.Payload, conflict, existing[predicateTypes[i]], identity, ropt)
			if err != nil {
				return fmt.Errorf("resolving conflict for %q: %w", subject.String(), err)
			}
			write[i], superseded[i] = shouldWrite, stale
			allSuperseded = append(allSuperseded, stale...)
		}
		if err := pruneMissingReferrers(subject, missing, allSuperseded, ropt); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown conflict mode: %q", conflict)
	}

	// Sign with bounded overlap. BundleSigner supports concurrent callers. A
	// payload that another subject of this call carries too is signed once
	// between them (see sharedSigner).
	//
	// The shared signer bounds the signatures in flight across the call. The
	// limit here bounds this subject's workers, so that the goroutines waiting
	// on the signer do not grow with the number of statements. A worker never
	// waits on another worker of its own subject (occurrence makes their keys
	// distinct), so a full group cannot be waiting on a statement that has not
	// been started.
	bundles := make([][]byte, len(statements))
	occurrences := map[string]int{}
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(attestConcurrencyLimit())
	for i, stmt := range statements {
		occurrence := occurrences[string(stmt.Payload)]
		occurrences[string(stmt.Payload)]++
		if !write[i] {
			continue
		}
		// Go blocks while the group is full. Once a worker has failed or the
		// call is cancelled, start no more.
		if gctx.Err() != nil {
			break
		}
		g.Go(func() error {
			bundleBytes, err := signer.sign(gctx, stmt.Payload, occurrence)
			if err != nil {
				return fmt.Errorf("signing attestation bundle for %q: %w", stmt.Digest.String(), err)
			}
			bundles[i] = bundleBytes
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	// The loop may have stopped early on a cancelled call with no worker left
	// to report it.
	if err := ctx.Err(); err != nil {
		return err
	}

	// Write one at a time, each followed by the deletion of what it
	// supersedes: each write and each prune may rewrite the subject's
	// fallback index. A failed delete does not stop the later statements; a
	// failed write or prune does.
	var retired []error
	for i, stmt := range statements {
		var written *v1.Hash
		if write[i] {
			h, err := writeBundleReferrer(stmt.Digest, bundles[i], predicateTypes[i], stmt.SubjectDescriptor, stmt.Synthetic, ropt)
			if err != nil {
				return mergeErrors(append(retired, fmt.Errorf("writing attestation bundle for %q: %w", stmt.Digest.String(), err))...)
			}
			written = &h
		}
		err := retireSuperseded(subject, superseded[i], written, ropt)
		if isRetireError(err) {
			retired = append(retired, err)
			continue
		}
		if err != nil {
			return mergeErrors(append(retired, err)...)
		}
	}
	return mergeErrors(retired...)
}

// resolveBundleConflict applies the conflict policy to a pending bundle write.
// It returns whether the caller should write, and the existing referrers the
// write supersedes, which the caller deletes with retireSuperseded once the
// write has succeeded (or right away when there is nothing to write). It
// deletes no referrer itself, so a failed sign or write leaves the previous
// bundle in place. It does drop referrers whose manifests are already gone
// from a fallback-tag index (see pruneMissingReferrers).
//
// REPLACE supersedes every matching referrer; SKIPSAME keeps one whose payload
// is byte-identical to the pending write, or that already says the same about
// this digest (see statementCovers), and that was signed by identity, skipping
// the write, and supersedes the rest. The payload alone does not say who signed
// it (a sign statement names only digests), so a bundle copied from another
// signer must not stand in for ours. Both modes converge on a single bundle per
// predicate type, so accumulation cannot outlive the next write even on
// repositories whose retention never reaps referrer manifests.
func resolveBundleConflict(digest name.Digest, predicateType string, newPayload []byte, conflict string, identity identityFunc, ropt []remote.Option, opts []ociremote.Option) (bool, []v1.Descriptor, error) {
	switch conflict {
	case "", Append:
		return true, nil, nil
	case SkipSame, Replace:
	default:
		return false, nil, fmt.Errorf("unknown conflict mode: %q", conflict)
	}

	byType, missing, err := listBundleReferrers(digest, opts, ropt)
	if err != nil {
		return false, nil, err
	}
	shouldWrite, superseded, err := supersedeBundleReferrers(digest, newPayload, conflict, byType[predicateType], identity, ropt)
	if err != nil {
		return false, nil, err
	}
	if err := pruneMissingReferrers(digest, missing, superseded, ropt); err != nil {
		return false, nil, err
	}
	return shouldWrite, superseded, nil
}

// supersedeBundleReferrers applies the conflict policy to a pending bundle
// write for digest, given the existing bundle referrers of its predicate type
// (see resolveBundleConflict for the policy). It returns whether to write and
// the referrers the write supersedes. It deletes nothing.
func supersedeBundleReferrers(digest name.Digest, newPayload []byte, conflict string, matching []v1.Descriptor, identity identityFunc, ropt []remote.Option) (bool, []v1.Descriptor, error) {
	var keep *v1.Hash
	if conflict == SkipSame {
		for _, m := range matching {
			existing, err := readBundleReferrer(digest.Repository, m.Digest, ropt)
			if err != nil {
				// A stale referrers-index entry (e.g. Artifact Registry's index
				// lagging a bulk deletion) describes a manifest that no longer
				// exists; it cannot match the new payload.
				if isReferrerNotFound(err) {
					continue
				}
				return false, nil, fmt.Errorf("reading referrer %s: %w", m.Digest, err)
			}
			if !bytes.Equal(existing.payload, newPayload) && !statementCovers(existing.payload, newPayload, digest) {
				continue
			}
			want, err := identity()
			if err != nil {
				return false, nil, fmt.Errorf("resolving signer identity: %w", err)
			}
			// A bundle without a readable Fulcio certificate (a key-signed or
			// malformed one) is not ours either.
			if have, err := certIdentityFromDER(existing.cert); err == nil && have == want {
				d := m.Digest
				keep = &d
				break
			}
		}
	}

	superseded := make([]v1.Descriptor, 0, len(matching))
	for _, m := range matching {
		if keep != nil && m.Digest == *keep {
			continue
		}
		superseded = append(superseded, m)
	}
	return keep == nil, superseded, nil
}

// retireSuperseded deletes the superseded referrers of digest, except written,
// the referrer the caller has just written in their place (nil when it wrote
// none), and drops what it deleted from a fallback-tag index. Callers run it
// only after their write succeeded, so until then the subject keeps its
// previous bundle. If a delete fails, both bundles stay listed and the next
// SKIPSAME or REPLACE run deletes the leftover.
//
// Failed deletes come back as a bare *RetireError, which callers collect and
// carry on past. A failed prune is an ordinary error: it stops the subject's
// later writes, since the next one would re-PUT an index naming a deleted
// manifest.
func retireSuperseded(digest name.Digest, superseded []v1.Descriptor, written *v1.Hash, ropt []remote.Option) error {
	deleted := make([]v1.Hash, 0, len(superseded))
	var failures []RetireFailure
	for _, m := range superseded {
		if written != nil && m.Digest == *written {
			continue
		}
		ref := digest.Digest(m.Digest.String())
		if err := remote.Delete(ref, ropt...); err != nil && !isReferrerNotFound(err) {
			failures = append(failures, newRetireFailure(digest, m.Digest, err))
			continue
		}
		// A NOT_FOUND delete means a stale referrers-index entry whose manifest
		// is already gone — the outcome the conflict policy wants. Record it as
		// deleted so pruneFallbackReferrers also drops it from a fallback-tag
		// index.
		deleted = append(deleted, m.Digest)
	}

	// On a registry without the native Referrers API, go-containerregistry
	// tracks referrers in a client-maintained sha256-<subject> fallback-tag
	// index. remote.Delete removes the referrer manifest but does NOT prune the
	// descriptor from that index (a documented gap in go-containerregistry's
	// Pusher.Delete). The next referrer write would then read the stale index,
	// append its referrer, and re-PUT an index still referencing the deleted
	// manifest, which a registry that validates index members rejects with
	// MANIFEST_UNKNOWN. Prune what was deleted, even when another delete
	// failed, so the next write commits a consistent index.
	var errs []error
	if len(failures) > 0 {
		errs = append(errs, &RetireError{Failures: failures})
	}
	if err := pruneFallbackReferrers(digest, deleted, ropt); err != nil {
		errs = append(errs, fmt.Errorf("pruning fallback referrers for %q: %w", digest.String(), err))
	}
	return mergeErrors(errs...)
}

// statementCovers reports whether an existing statement already says about
// digest what a pending one would: the same predicate type and predicate, with
// digest among its subjects under the same name and annotations. The two may
// differ in which other subjects they name.
//
// This is what keeps SKIPSAME stable for multi-subject statements. A digest
// can belong to more than one set of subjects, such as a platform image that
// two indexes share or that a rebuild left unchanged. Each set's statement
// names the digest, and comparing payloads alone would have every write for
// one set replace the other's bundle on that digest, and be replaced in turn.
func statementCovers(existing, pending []byte, digest name.Digest) bool {
	h, err := v1.NewHash(digest.DigestStr())
	if err != nil {
		return false
	}

	type statement struct {
		Type          string           `json:"_type"`
		PredicateType string           `json:"predicateType"`
		Subject       []map[string]any `json:"subject"`
		Predicate     any              `json:"predicate"`
	}
	// Numbers stay as written (json.Number) rather than becoming float64, which
	// would make two integers past 2^53 compare equal and keep an attestation
	// whose predicate has changed.
	decode := func(payload []byte, into *statement) bool {
		dec := json.NewDecoder(bytes.NewReader(payload))
		dec.UseNumber()
		if dec.Decode(into) != nil {
			return false
		}
		_, err := dec.Token()
		return errors.Is(err, io.EOF)
	}
	var have, want statement
	if !decode(existing, &have) || !decode(pending, &want) {
		return false
	}
	if have.Type != want.Type || have.PredicateType != want.PredicateType || !reflect.DeepEqual(have.Predicate, want.Predicate) {
		return false
	}

	subjectFor := func(subjects []map[string]any) map[string]any {
		for _, subject := range subjects {
			digests, _ := subject["digest"].(map[string]any)
			if digests[h.Algorithm] == h.Hex {
				return subject
			}
		}
		return nil
	}
	haveSubject, wantSubject := subjectFor(have.Subject), subjectFor(want.Subject)
	return haveSubject != nil && wantSubject != nil && reflect.DeepEqual(haveSubject, wantSubject)
}

// pruneMissingReferrers drops from subject's fallback-tag index the referrers
// whose manifests are already gone: missing, which the listing found gone, and
// any of superseded that no longer exists. A referrer write re-PUTs the index
// with every entry it lists, and a registry that validates index members
// rejects one naming a missing manifest, so such an entry must go before the
// write, not after it with the rest of superseded. It leaves live referrers
// alone and is a no-op on a registry with the native Referrers API.
func pruneMissingReferrers(subject name.Digest, missing []v1.Hash, superseded []v1.Descriptor, ropt []remote.Option) error {
	if len(missing) == 0 && len(superseded) == 0 {
		return nil
	}
	native, err := hasReferrersAPI(subject, ropt)
	if err != nil {
		return err
	}
	if native {
		return nil
	}
	gone := slices.Clone(missing)
	for _, m := range superseded {
		_, err := remote.Head(subject.Digest(m.Digest.String()), ropt...)
		if isReferrerNotFound(err) {
			gone = append(gone, m.Digest)
		} else if err != nil {
			return fmt.Errorf("checking referrer %s of %q: %w", m.Digest, subject.String(), err)
		}
	}
	if err := pruneFallbackIndex(subject, gone, ropt); err != nil {
		return fmt.Errorf("pruning fallback referrers for %q: %w", subject.String(), err)
	}
	return nil
}

// pruneFallbackReferrers removes the given descriptors from the sha256-<subject>
// fallback-tag index, if one exists. On a registry that serves the native
// Referrers API it touches no tag: such a registry computes referrers itself,
// and a sha256-<subject> tag there, even one that answers (a registry may
// serve one synthetically), is not an index this client maintains. The
// fallback tag layout mirrors go-containerregistry's unexported fallbackTag:
// the subject digest with its ":" replaced by "-", as a tag on the subject's
// repository.
func pruneFallbackReferrers(subject name.Digest, deleted []v1.Hash, ropt []remote.Option) error {
	if len(deleted) == 0 {
		return nil
	}

	native, err := hasReferrersAPI(subject, ropt)
	if err != nil {
		return err
	}
	if native {
		return nil
	}
	return pruneFallbackIndex(subject, deleted, ropt)
}

// pruneFallbackIndex removes the given descriptors from the sha256-<subject>
// fallback-tag index, if one exists. Callers have established that the
// registry lacks the native Referrers API.
func pruneFallbackIndex(subject name.Digest, deleted []v1.Hash, ropt []remote.Option) error {
	if len(deleted) == 0 {
		return nil
	}

	tag := subject.Context().Tag(strings.Replace(subject.DigestStr(), ":", "-", 1))
	desc, err := remote.Get(tag, ropt...)
	if err != nil {
		if isReferrerNotFound(err) {
			// No fallback index: nothing left to prune.
			return nil
		}
		return fmt.Errorf("fetching fallback index %q: %w", tag.String(), err)
	}

	var im v1.IndexManifest
	if err := json.Unmarshal(desc.Manifest, &im); err != nil {
		return fmt.Errorf("parsing fallback index %q: %w", tag.String(), err)
	}

	drop := make(map[v1.Hash]struct{}, len(deleted))
	for _, h := range deleted {
		drop[h] = struct{}{}
	}
	kept := im.Manifests[:0]
	changed := false
	for _, m := range im.Manifests {
		if _, ok := drop[m.Digest]; ok {
			changed = true
			continue
		}
		kept = append(kept, m)
	}
	if !changed {
		return nil
	}
	im.Manifests = kept

	if err := remote.Put(tag, &fallbackIndex{im: im}, ropt...); err != nil {
		return fmt.Errorf("rewriting fallback index %q: %w", tag.String(), err)
	}
	return nil
}

// noReferrersAPI is the error go-containerregistry returns from
// remote.Referrers with the tag fallback disabled when the registry's referrers
// endpoint does not answer with an OCI image index. It is not exported as a
// value, so it is matched by its message (pinned by
// TestHasReferrersAPI).
const noReferrersAPI = "does not support the Referrers API"

// hasReferrersAPI reports whether the registry of subject serves the native
// Referrers API, asking its referrers endpoint the same way
// go-containerregistry does before it falls back to the tag schema.
func hasReferrersAPI(subject name.Digest, ropt []remote.Option) (bool, error) {
	// Clip so that the append never writes into a backing array that
	// concurrent callers share.
	_, err := remote.Referrers(subject, append(slices.Clip(ropt), remote.WithReferrersTagFallback(false))...)
	if err == nil {
		return true, nil
	}
	if strings.Contains(err.Error(), noReferrersAPI) {
		return false, nil
	}
	return false, fmt.Errorf("probing referrers API for %q: %w", subject.String(), err)
}

// fallbackIndex serializes a pruned fallback-tag index for a manifest PUT,
// mirroring go-containerregistry's unexported fallbackTaggable.
type fallbackIndex struct {
	im v1.IndexManifest
}

func (f *fallbackIndex) RawManifest() ([]byte, error)            { return json.Marshal(f.im) }
func (f *fallbackIndex) MediaType() (ggcrtypes.MediaType, error) { return ggcrtypes.OCIImageIndex, nil }

func isReferrerNotFound(err error) bool {
	var terr *transport.Error
	return errors.As(err, &terr) && terr.StatusCode == http.StatusNotFound
}

// bundleMediaTypePrefix matches sigstore bundle media types across all
// versions (v0.1 / v0.2 / v0.3 / future v0.4+). Sigstore-go's MediaTypeString
// is version-specific; prefix-matching here mirrors how cosign itself
// filters bundle referrers in pkg/oci/remote/signatures.go.
const bundleMediaTypePrefix = "application/vnd.dev.sigstore.bundle"

// bundleReferrersByPredicateType lists digest's referrers once and returns the
// sigstore bundles among them, grouped by the predicate type each carries.
func bundleReferrersByPredicateType(digest name.Digest, opts []ociremote.Option, ropt []remote.Option) (map[string][]v1.Descriptor, error) {
	byType, _, err := listBundleReferrers(digest, opts, ropt)
	return byType, err
}

// listBundleReferrers is bundleReferrersByPredicateType that also returns the
// listed referrers it found already gone (see bundleReferrerKind).
func listBundleReferrers(digest name.Digest, opts []ociremote.Option, ropt []remote.Option) (map[string][]v1.Descriptor, []v1.Hash, error) {
	idx, err := ociremote.Referrers(digest, "", opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("listing referrers: %w", err)
	}

	byType := map[string][]v1.Descriptor{}
	var missing []v1.Hash
	for _, m := range idx.Manifests {
		predicateType, ok, gone, err := bundleReferrerKind(digest.Repository, m, ropt)
		if err != nil {
			return nil, nil, err
		}
		if gone {
			missing = append(missing, m.Digest)
		}
		if ok {
			byType[predicateType] = append(byType[predicateType], m)
		}
	}
	return byType, missing, nil
}

// bundleReferrerPredicateType reports whether the referrer described by m is a
// sigstore bundle and, if so, the predicate type it carries. It trusts the
// referrers-index descriptor when the registry populated both artifactType and
// the predicateType annotation, and otherwise consults the referrer manifest,
// which is authoritative on every registry. This keeps REPLACE/SKIPSAME correct
// on registries that omit those fields from the referrers index — notably
// go-containerregistry's tag-schema fallback, whose index descriptors carry an
// artifactType but no annotations.
func bundleReferrerPredicateType(repo name.Repository, m v1.Descriptor, ropt []remote.Option) (string, bool, error) {
	pt, ok, _, err := bundleReferrerKind(repo, m, ropt)
	return pt, ok, err
}

// bundleReferrerKind is bundleReferrerPredicateType that also reports whether
// it found the referrer's manifest gone. Only the slow path reads the
// manifest, so a gone referrer the fast path accepts is not reported.
func bundleReferrerKind(repo name.Repository, m v1.Descriptor, ropt []remote.Option) (string, bool, bool, error) {
	// Fast path: the index descriptor already carries what we need (zot, GAR, …),
	// so no per-referrer manifest fetch is required.
	if strings.HasPrefix(m.ArtifactType, bundleMediaTypePrefix) {
		if pt, ok := m.Annotations[ociremote.BundlePredicateType]; ok {
			return pt, true, false, nil
		}
	}

	// Slow path: the registry dropped artifactType and/or annotations from the
	// index, or reported the config descriptor's media type as the artifactType
	// (the OCI referrers spec permits this, and cosign bundles use the empty-config
	// media type, so a real bundle can surface here with a non-bundle
	// artifactType). The referrer manifest is authoritative.
	at, ann, err := referrerManifestInfo(repo, m.Digest, ropt)
	if err != nil {
		if isReferrerNotFound(err) {
			// Dangling fallback-index entry for an already-deleted referrer.
			return "", false, true, nil
		}
		return "", false, false, err
	}
	if !strings.HasPrefix(at, bundleMediaTypePrefix) {
		return "", false, false, nil
	}
	pt, ok := ann[ociremote.BundlePredicateType]
	return pt, ok, false, nil
}

// bundleReferrerMatches reports whether the referrer described by m is a
// sigstore bundle carrying predicateType.
func bundleReferrerMatches(repo name.Repository, m v1.Descriptor, predicateType string, ropt []remote.Option) (bool, error) {
	pt, ok, err := bundleReferrerPredicateType(repo, m, ropt)
	if err != nil {
		return false, err
	}
	return ok && pt == predicateType, nil
}

// referrerManifestInfo fetches a referrer manifest and returns its top-level
// artifactType and annotations.
func referrerManifestInfo(repo name.Repository, descDigest v1.Hash, ropt []remote.Option) (string, map[string]string, error) {
	d, err := remote.Get(repo.Digest(descDigest.String()), ropt...)
	if err != nil {
		return "", nil, err
	}
	var mf struct {
		ArtifactType string            `json:"artifactType"`
		Annotations  map[string]string `json:"annotations"`
	}
	if err := json.Unmarshal(d.Manifest, &mf); err != nil {
		return "", nil, fmt.Errorf("parsing referrer manifest %s: %w", descDigest, err)
	}
	return mf.ArtifactType, mf.Annotations, nil
}

// bundleReferrer is what SKIPSAME reads from an existing bundle referrer: the
// DSSE envelope payload and the DER of the leaf signing certificate, nil when
// the bundle carries none.
type bundleReferrer struct {
	payload, cert []byte
}

// readBundleReferrer fetches the given referrer manifest, reads its first
// layer (the protobuf bundle), and returns the wrapped DSSE envelope payload
// and the leaf certificate.
func readBundleReferrer(repo name.Repository, descDigest v1.Hash, ropt []remote.Option) (bundleReferrer, error) {
	ref := repo.Digest(descDigest.String())
	img, err := remote.Image(ref, ropt...)
	if err != nil {
		return bundleReferrer{}, fmt.Errorf("fetching referrer image: %w", err)
	}
	layers, err := img.Layers()
	if err != nil {
		return bundleReferrer{}, fmt.Errorf("getting layers: %w", err)
	}
	if len(layers) == 0 {
		return bundleReferrer{}, fmt.Errorf("referrer has no layers")
	}
	rc, err := layers[0].Uncompressed()
	if err != nil {
		return bundleReferrer{}, fmt.Errorf("opening layer: %w", err)
	}
	defer rc.Close()

	bundleBytes, err := io.ReadAll(rc)
	if err != nil {
		return bundleReferrer{}, fmt.Errorf("reading bundle bytes: %w", err)
	}

	var bundle protobundle.Bundle
	if err := protojson.Unmarshal(bundleBytes, &bundle); err != nil {
		return bundleReferrer{}, fmt.Errorf("unmarshaling bundle: %w", err)
	}
	env := bundle.GetDsseEnvelope()
	if env == nil {
		return bundleReferrer{}, fmt.Errorf("bundle has no DSSE envelope")
	}
	vm := bundle.GetVerificationMaterial()
	cert := vm.GetCertificate().GetRawBytes()
	if chain := vm.GetX509CertificateChain().GetCertificates(); cert == nil && len(chain) > 0 {
		cert = chain[0].GetRawBytes()
	}
	return bundleReferrer{payload: env.Payload, cert: cert}, nil
}
