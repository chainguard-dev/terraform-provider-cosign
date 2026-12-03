package secant

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/types"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/random"
	ctypes "github.com/sigstore/cosign/v3/pkg/types"
	"github.com/sigstore/sigstore-go/pkg/sign"
)

// bundleSigners returns the identity each bundle referrer of predicateType on
// d was signed by.
func bundleSigners(t *testing.T, d name.Digest, predicateType string) []certIdentity {
	t.Helper()
	matching, err := matchingBundleReferrers(d, predicateType, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]certIdentity, 0, len(matching))
	for _, m := range matching {
		b, err := readBundleReferrer(d.Repository, m.Digest, nil)
		if err != nil {
			t.Fatal(err)
		}
		id, err := certIdentityFromDER(b.cert)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

// TestSkipSameIsIdentityAware pins that SKIPSAME keeps an existing bundle only
// when the current signer signed it. A sign statement names only digests, so a
// bundle copied from another signer carries a byte-identical payload; it must
// be replaced with the current signer's, not stand in for it.
func TestSkipSameIsIdentityAware(t *testing.T) {
	ctx := context.Background()

	type op struct {
		name          string
		predicateType string
		run           func(t *testing.T, signer contentSigner, d name.Digest) error
	}
	ops := []op{{
		name:          "SignBundle",
		predicateType: ctypes.CosignSignPredicateType,
		run: func(_ *testing.T, signer contentSigner, d name.Digest) error {
			return signBundle(ctx, SkipSame, nil, signer, []name.Digest{d}, nil)
		},
	}, {
		name:          "AttestBundle",
		predicateType: testPredicateType,
		run: func(t *testing.T, signer contentSigner, d name.Digest) error {
			stmt, err := NewStatement(d, strings.NewReader(`{"some":"predicate"}`), testPredicateType)
			if err != nil {
				t.Fatal(err)
			}
			return attestBundle(ctx, SkipSame, []*types.Statement{stmt}, signer, nil)
		},
	}}

	for _, o := range ops {
		for _, referrersSupport := range []bool{true, false} {
			for _, tc := range []struct {
				name        string
				second      string
				wantSigns   int
				wantSigners []string
			}{
				{name: "other identity replaces", second: "signer-b", wantSigns: 1, wantSigners: []string{"signer-b"}},
				{name: "same identity skips", second: "signer-a", wantSigns: 0, wantSigners: []string{"signer-a"}},
			} {
				t.Run(fmt.Sprintf("%s/referrersSupport=%t/%s", o.name, referrersSupport, tc.name), func(t *testing.T) {
					repo := newTestRepo(t, referrersSupport)
					img, err := random.Image(1024, 1)
					if err != nil {
						t.Fatal(err)
					}
					d := pushImage(t, repo, img)

					first := &fakeContentSigner{t: t, identity: "signer-a"}
					if err := o.run(t, first, d); err != nil {
						t.Fatalf("first sign: %v", err)
					}
					before := bundlePayloads(t, d, o.predicateType)

					second := &fakeContentSigner{t: t, identity: tc.second}
					if err := o.run(t, second, d); err != nil {
						t.Fatalf("second sign: %v", err)
					}
					if second.calls != tc.wantSigns {
						t.Errorf("second sign performed %d signs, want %d", second.calls, tc.wantSigns)
					}

					// Same payload either way: only the signer differs.
					if after := bundlePayloads(t, d, o.predicateType); !slices.EqualFunc(before, after, bytes.Equal) {
						t.Errorf("payloads changed: before %q, after %q", before, after)
					}
					var want []certIdentity
					for _, s := range tc.wantSigners {
						id, _ := testIdentity(t, s)()
						want = append(want, id)
					}
					if got := bundleSigners(t, d, o.predicateType); !slices.Equal(got, want) {
						t.Errorf("bundle signers = %v, want %v", got, want)
					}
					if !referrersSupport {
						assertFallbackIndexConsistent(t, d)
					}
				})
			}
		}
	}
}

// TestSkipSameReplacesBundleWithoutCertificate pins that an identical payload
// in a bundle with no Fulcio certificate (such as a key-signed one) does not
// suppress the write.
func TestSkipSameReplacesBundleWithoutCertificate(t *testing.T) {
	repo := setupTestRepo(t)
	img, err := random.Image(1024, 1)
	if err != nil {
		t.Fatal(err)
	}
	d := pushImage(t, repo, img)

	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	if err := writeBundleReferrer(d, bundleWithDSSEPayloadAs(t, payload, ""), testPredicateType, nil, false, nil); err != nil {
		t.Fatal(err)
	}

	shouldWrite, err := resolveBundleConflict(d, testPredicateType, payload, SkipSame, testIdentity(t, defaultTestSigner), nil, nil)
	if err != nil {
		t.Fatalf("resolveBundleConflict: %v", err)
	}
	if !shouldWrite {
		t.Error("SKIPSAME kept a bundle without a certificate")
	}
	if got := len(bundlePayloads(t, d, testPredicateType)); got != 0 {
		t.Errorf("got %d referrers after resolve, want 0", got)
	}
}

// TestBundleSignerIdentity pins that BundleSigner reports the SAN and OIDC
// issuer of the certificate its provider returns for the current token.
func TestBundleSignerIdentity(t *testing.T) {
	keypair, err := sign.NewEphemeralKeypair(nil)
	if err != nil {
		t.Fatal(err)
	}
	bs := &BundleSigner{
		oidc:    subjectOIDCProvider{},
		keypair: keypair,
		certs:   certProviderFunc(func(string) []byte { return testCert(t, "signer-b") }),
	}
	ctx := context.WithValue(context.Background(), subjectCtxKey{}, "signer-b")
	got, err := bs.signerIdentity(ctx)
	if err != nil {
		t.Fatalf("signerIdentity: %v", err)
	}
	want := certIdentity{san: "https://identity.test/signer-b", issuer: testOIDCIssuer}
	if got != want {
		t.Errorf("signerIdentity = %+v, want %+v", got, want)
	}
}

type certProviderFunc func(idToken string) []byte

func (f certProviderFunc) GetCertificate(_ context.Context, _ sign.Keypair, opts *sign.CertificateProviderOptions) ([]byte, error) {
	return f(opts.IDToken), nil
}
