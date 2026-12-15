package secant

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/phase"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"google.golang.org/protobuf/encoding/protojson"
)

// signData signs content into a serialized protobuf bundle with a certificate
// from bs.certs for idToken's identity. It builds the same timestamp authority
// and Rekor clients as cosign's bundle.SignData, which signs on
// context.Background and has no option for the Rekor transport, and signs with
// ctx through bs.transport.
//
// TODO: delete this copy and call cbundle.SignData with
// SignOptions{CertificateProvider: bs.certs, TSAClientTransport: bs.transport,
// RekorClientTransport: bs.transport} once cosign's SignData honors ctx and
// accepts a Rekor transport.
func (bs *BundleSigner) signData(ctx context.Context, content sign.Content, idToken string) ([]byte, error) {
	now := time.Now()
	sc := bs.signingConfig
	if bs.scSource != nil {
		sc = bs.scSource.get(ctx)
	}
	opts := sign.BundleOptions{
		Context:                    ctx,
		TrustedRoot:                bs.trustedMaterial,
		CertificateProvider:        bs.certs,
		CertificateProviderOptions: &sign.CertificateProviderOptions{IDToken: idToken},
	}

	if urls := sc.TimestampAuthorityURLs(); len(urls) != 0 {
		svcs, err := root.SelectServices(urls, sc.TimestampAuthorityURLsConfig(), sign.TimestampAuthorityAPIVersions, now)
		if err != nil {
			return nil, fmt.Errorf("selecting timestamp authorities: %w", err)
		}
		for _, svc := range svcs {
			tsaTransport := phase.FixedTransport(bs.transport, phase.Timestamp)
			if bs.tsaHeader.value != "" {
				u, err := url.Parse(svc.URL)
				if err != nil {
					return nil, fmt.Errorf("parsing timestamp authority URL: %w", err)
				}
				tsaTransport = &headerTransport{base: tsaTransport, scheme: u.Scheme, host: u.Host, field: bs.tsaHeader}
			}
			// cosign retries once. Timestamp requests are safe to repeat,
			// so retry them more and sign again less often.
			opts.TimestampAuthorities = append(opts.TimestampAuthorities, sign.NewTimestampAuthority(&sign.TimestampAuthorityOptions{
				URL:       svc.URL,
				Timeout:   30 * time.Second,
				Retries:   3,
				Transport: tsaTransport,
				UserAgent: bs.userAgent,
			}))
		}
	}

	var usingRekorV2 bool
	if urls := sc.RekorLogURLs(); len(urls) != 0 {
		svcs, err := root.SelectServices(urls, sc.RekorLogURLsConfig(), sign.RekorAPIVersions, now)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errSelectingRekorLogs, err)
		}
		for _, svc := range svcs {
			rekorPhase := phase.RekorV1
			rekorTransport := bs.transport
			if svc.MajorAPIVersion == 2 {
				usingRekorV2 = true
				rekorPhase = phase.RekorV2
				if bs.rekorV2Header.value != "" {
					u, err := url.Parse(svc.URL)
					if err != nil {
						return nil, fmt.Errorf("parsing rekor log URL: %w", err)
					}
					rekorTransport = &headerTransport{base: rekorTransport, scheme: u.Scheme, host: u.Host, field: bs.rekorV2Header}
				}
			}
			opts.TransparencyLogs = append(opts.TransparencyLogs, &timedTransparency{
				phase: rekorPhase,
				inner: sign.NewRekor(&sign.RekorOptions{
					BaseURL:   svc.URL,
					Timeout:   90 * time.Second,
					Retries:   1,
					Version:   svc.MajorAPIVersion,
					Transport: rekorTransport,
					UserAgent: bs.userAgent,
				}),
			})
		}
	}
	// Rekor v2 does not timestamp entries, so a short-lived Fulcio
	// certificate logged there needs a timestamp authority to verify.
	if usingRekorV2 && len(opts.TimestampAuthorities) == 0 {
		return nil, errors.New("a timestamp authority must be provided to request a short-lived certificate that will be logged to Rekor")
	}

	bundle, err := sign.Bundle(content, bs.keypair, opts)
	if err != nil {
		return nil, fmt.Errorf("error signing bundle: %w", err)
	}
	return protojson.Marshal(bundle)
}

// timedTransparency records each transparency log upload as one call of phase.
type timedTransparency struct {
	phase string
	inner sign.Transparency
}

func (t *timedTransparency) GetTransparencyLogEntry(ctx context.Context, keyOrCertPEM []byte, b *protobundle.Bundle) error {
	ctx, done := phase.StartSpan(ctx, t.phase)
	err := t.inner.GetTransparencyLogEntry(ctx, keyOrCertPEM, b)
	done(err)
	return err
}

// headerField is one HTTP header to add to requests.
type headerField struct {
	name, value string
}

// headerTransport sets field on requests to scheme://host and sends every
// request through base, or http.DefaultTransport if base is nil. A request
// to any other host, such as one a redirect leads to, goes out unchanged.
type headerTransport struct {
	base         http.RoundTripper
	scheme, host string
	field        headerField
}

func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	if strings.EqualFold(req.URL.Scheme, t.scheme) && strings.EqualFold(req.URL.Host, t.host) {
		// A RoundTripper must not modify the caller's request.
		req = req.Clone(req.Context())
		req.Header.Set(t.field.name, t.field.value)
	}
	return base.RoundTrip(req)
}
