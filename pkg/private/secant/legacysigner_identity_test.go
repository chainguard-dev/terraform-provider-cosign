package secant

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/fulcio"
	"github.com/sigstore/cosign/v3/pkg/oci"
	"github.com/sigstore/cosign/v3/pkg/oci/static"
)

// newLegacySigner builds a fulcio.NewSigner over f's legacy API, with f's
// CT log key where the signer's SCT check reads it from.
func newLegacySigner(t *testing.T, f *testFulcio) *fulcio.SignerVerifier {
	t.Helper()
	f.ctLogPubKeyFile(t)
	sv, err := fulcio.NewSigner(subjectOIDCProvider{}, f.legacy())
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	return sv
}

// cosignAs signs payload with sv as sub and checks that the signature
// carries a cert for sub and the chain the legacy API returned. It reports
// failures with t.Errorf so it can run off the test goroutine, and returns
// nil after one.
func cosignAs(t *testing.T, sv *fulcio.SignerVerifier, f *testFulcio, sub, payload string) oci.Signature {
	t.Helper()
	ctx := context.WithValue(context.Background(), subjectCtxKey{}, sub)
	sig, err := sv.Cosign(ctx, strings.NewReader(payload))
	if err != nil {
		t.Errorf("Cosign as %s: %v", sub, err)
		return nil
	}
	cert, err := sig.Cert()
	if err != nil {
		t.Errorf("cert: %v", err)
		return nil
	}
	if got := cert.Subject.CommonName; got != sub {
		t.Errorf("signed as %q with a cert for %q", sub, got)
	}
	ann, err := sig.Annotations()
	if err != nil {
		t.Errorf("annotations: %v", err)
		return nil
	}
	if got, want := ann[static.ChainAnnotationKey], f.chainPEM(); got != want {
		t.Errorf("as %s, chain annotation = %q, want %q", sub, got, want)
	}
	return sig
}

// TestLegacySignerSignsAsCallerIdentity signs as two identities in turn and
// checks that each signature carries a cert for the identity of its call's
// token, and that an identity's second sign reuses its cached cert rather
// than fetching a new one.
func TestLegacySignerSignsAsCallerIdentity(t *testing.T) {
	f := newTestFulcio(t)
	sv := newLegacySigner(t, f)

	certs := map[string][]byte{}
	for _, sub := range []string{"org-a/identity", "org-b/identity", "org-a/identity", "org-b/identity"} {
		sig := cosignAs(t, sv, f, sub, "payload for "+sub)
		if sig == nil {
			t.FailNow()
		}
		cert, err := sig.Cert()
		if err != nil {
			t.Fatalf("cert: %v", err)
		}
		if prev, ok := certs[sub]; ok && !bytes.Equal(prev, cert.Raw) {
			t.Errorf("as %s, signed with a new cert inside one expiry window", sub)
		}
		certs[sub] = cert.Raw
	}

	if got := f.fetchCount(); got != 2 {
		t.Errorf("Fulcio fetches = %d, want 2 (one per identity)", got)
	}
}

// TestLegacySignerConcurrentIdentities signs as several identities at once
// and checks that no signature carries another identity's cert, and that
// concurrent signs as one identity coalesce onto one Fulcio fetch.
func TestLegacySignerConcurrentIdentities(t *testing.T) {
	f := newTestFulcio(t)
	sv := newLegacySigner(t, f)

	subs := []string{"org-a/identity", "org-b/identity", "org-c/identity"}
	var wg sync.WaitGroup
	for i := range 60 {
		sub := subs[i%len(subs)]
		wg.Go(func() { cosignAs(t, sv, f, sub, sub) })
	}
	wg.Wait()

	if got := f.fetchCount(); got != len(subs) {
		t.Errorf("Fulcio fetches = %d, want %d (one per identity)", got, len(subs))
	}
}
