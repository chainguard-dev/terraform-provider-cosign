package secant

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/partial"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	intotov1 "github.com/in-toto/attestation/go/v1"
	ctypes "github.com/sigstore/cosign/v3/pkg/types"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"google.golang.org/protobuf/encoding/protojson"
)

// fakeContentSigner stands in for BundleSigner: it wraps each DSSE payload it
// is asked to sign in a minimal bundle with a certificate for identity
// (defaultTestSigner when empty) and counts invocations.
type fakeContentSigner struct {
	t        *testing.T
	identity string
	calls    int
}

func (f *fakeContentSigner) name() string {
	if f.identity == "" {
		return defaultTestSigner
	}
	return f.identity
}

func (f *fakeContentSigner) SignContent(_ context.Context, content sign.Content) ([]byte, error) {
	f.calls++
	dsse, ok := content.(*sign.DSSEData)
	if !ok {
		f.t.Fatalf("SignContent() got content type %T, want *sign.DSSEData", content)
	}
	return bundleWithDSSEPayloadAs(f.t, dsse.Data, f.name()), nil
}

func (f *fakeContentSigner) signerIdentity(context.Context) (certIdentity, error) {
	return testIdentity(f.t, f.name())()
}

// defaultTestSigner names the test identity that fakes sign as by default.
const defaultTestSigner = "signer-a"

const testOIDCIssuer = "https://issuer.test"

var (
	testCertsMu sync.Mutex
	testCerts   = map[string][]byte{} // signer name -> DER
)

// testCert returns a self-signed certificate issued to the test identity
// named signer: a URI SAN https://identity.test/<signer> and a Fulcio OIDC
// issuer extension of testOIDCIssuer, the same for every call.
func testCert(t testing.TB, signer string) []byte {
	t.Helper()
	testCertsMu.Lock()
	defer testCertsMu.Unlock()
	if der, ok := testCerts[signer]; ok {
		return der
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := asn1.MarshalWithParams(testOIDCIssuer, "utf8")
	if err != nil {
		t.Fatal(err)
	}
	san, err := url.Parse("https://identity.test/" + signer)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		URIs:         []*url.URL{san},
		ExtraExtensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8},
			Value: issuer,
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	testCerts[signer] = der
	return der
}

// testIdentity returns the identity of testCert(t, signer).
func testIdentity(t testing.TB, signer string) identityFunc {
	t.Helper()
	id, err := certIdentityFromDER(testCert(t, signer))
	if err != nil {
		t.Fatal(err)
	}
	return func() (certIdentity, error) { return id, nil }
}

// TestSignBundleWalksIndexChildren mirrors TestSign for the bundle path: the
// walk must attach a sign-predicate bundle to the index and to each child
// manifest, each bundle's statement naming that entity as its subject.
func TestSignBundleWalksIndexChildren(t *testing.T) {
	ctx := context.Background()

	for _, referrersSupport := range []bool{true, false} {
		t.Run(fmt.Sprintf("referrersSupport=%t", referrersSupport), func(t *testing.T) {
			repo, rec := newRecordingTestRepo(t, referrersSupport)

			idx, err := random.Index(1024, 1, 2)
			if err != nil {
				t.Fatal(err)
			}
			if err := remote.WriteIndex(repo.Tag("latest"), idx); err != nil {
				t.Fatal(err)
			}

			im, err := idx.IndexManifest()
			if err != nil {
				t.Fatal(err)
			}
			h, err := idx.Digest()
			if err != nil {
				t.Fatal(err)
			}
			digests := []name.Digest{repo.Digest(h.String())}
			for _, m := range im.Manifests {
				digests = append(digests, repo.Digest(m.Digest.String()))
			}
			rec.reset()

			signer := &fakeContentSigner{t: t}
			if err := signBundle(ctx, SkipSame, nil, signer, digests[:1], nil); err != nil {
				t.Fatalf("signBundle() = %v", err)
			}

			// The walk signs the index and each of its children, and every
			// bundle's statement names the entity it is attached to.
			for _, d := range digests {
				assertOneSignBundle(t, d)
			}
			if signer.calls != len(digests) {
				t.Errorf("got %d sign operations, want %d", signer.calls, len(digests))
			}

			// The walk already fetched every entity, so the referrer subject
			// descriptors come from those fetches — no HEAD per entity — and
			// carry the media type, digest and size a HEAD would have returned.
			for _, d := range digests {
				if heads := rec.subjectRequests(d, http.MethodHead); len(heads) != 0 {
					t.Errorf("subject %s was HEADed: %v", d, heads)
				}
			}
			for _, d := range digests {
				want, err := remote.Head(d)
				if err != nil {
					t.Fatal(err)
				}
				for _, got := range signBundleSubjects(t, d) {
					if got == nil {
						t.Fatalf("sign bundle for %s has no subject descriptor", d)
					}
					if got.MediaType != want.MediaType || got.Digest != want.Digest || got.Size != want.Size {
						t.Errorf("sign bundle subject for %s = %+v, want {%s %s %d}", d, *got, want.MediaType, want.Digest, want.Size)
					}
				}
			}

			// A SKIPSAME re-run finds every bundle already in place and signs
			// nothing.
			signer.calls = 0
			if err := signBundle(ctx, SkipSame, nil, signer, digests[:1], nil); err != nil {
				t.Fatalf("signBundle() re-run = %v", err)
			}
			if signer.calls != 0 {
				t.Errorf("re-run performed %d sign operations, want 0", signer.calls)
			}
			for _, d := range digests {
				if got := len(signBundleStatements(t, d)); got != 1 {
					t.Errorf("got %d sign bundles for %s after re-run, want 1", got, d)
				}
			}

			// A REPLACE run re-signs every walked entity — pinning that the
			// caller's conflict mode reaches the per-digest path — and still
			// converges on one bundle per digest.
			signer.calls = 0
			if err := signBundle(ctx, Replace, nil, signer, digests[:1], nil); err != nil {
				t.Fatalf("signBundle() REPLACE = %v", err)
			}
			if signer.calls != len(digests) {
				t.Errorf("REPLACE run performed %d sign operations, want %d", signer.calls, len(digests))
			}
			for _, d := range digests {
				if got := len(signBundleStatements(t, d)); got != 1 {
					t.Errorf("got %d sign bundles for %s after REPLACE, want 1", got, d)
				}
			}
		})
	}
}

// signBundleSubjects returns the subject descriptor of each sign-predicate
// bundle referrer manifest attached to d.
func signBundleSubjects(t *testing.T, d name.Digest) []*v1.Descriptor {
	t.Helper()

	matching, err := matchingBundleReferrers(d, ctypes.CosignSignPredicateType, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	subjects := make([]*v1.Descriptor, 0, len(matching))
	for _, m := range matching {
		desc, err := remote.Get(d.Context().Digest(m.Digest.String()))
		if err != nil {
			t.Fatal(err)
		}
		mf, err := v1.ParseManifest(bytes.NewReader(desc.Manifest))
		if err != nil {
			t.Fatal(err)
		}
		subjects = append(subjects, mf.Subject)
	}
	return subjects
}

// signBundleStatements returns the DSSE statement payload of each
// sign-predicate bundle referrer attached to d.
func signBundleStatements(t *testing.T, d name.Digest) [][]byte {
	t.Helper()

	matching, err := matchingBundleReferrers(d, ctypes.CosignSignPredicateType, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	payloads := make([][]byte, 0, len(matching))
	for _, m := range matching {
		b, err := readBundleReferrer(d.Repository, m.Digest, nil)
		if err != nil {
			t.Fatal(err)
		}
		payloads = append(payloads, b.payload)
	}
	return payloads
}

// recordingRegistry logs every request served by a test registry, so a test
// can prove which manifests the code under test did not touch.
type recordingRegistry struct {
	mu   sync.Mutex
	reqs []string
}

// reset discards requests recorded so far, so a test can separate its own
// setup traffic from the code under test.
func (r *recordingRegistry) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = nil
}

func (r *recordingRegistry) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reqs = append(r.reqs, req.Method+" "+req.URL.Path)
}

// subjectRequests returns the requests with any of the given methods against
// the subject manifest itself, addressed by digest — as opposed to its
// referrers or the sha256-<digest> fallback-tag index, which the writer
// legitimately reads.
func (r *recordingRegistry) subjectRequests(d name.Digest, methods ...string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	path := "/v2/" + d.Context().RepositoryStr() + "/manifests/" + d.DigestStr()
	var reqs []string
	for _, req := range r.reqs {
		for _, m := range methods {
			if req == m+" "+path {
				reqs = append(reqs, req)
			}
		}
	}
	return reqs
}

func newRecordingTestRepo(t *testing.T, referrersSupport bool) (name.Repository, *recordingRegistry) {
	t.Helper()

	rec := &recordingRegistry{}
	reg := registry.New(registry.WithReferrersSupport(referrersSupport))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		rec.record(req)
		reg.ServeHTTP(w, req)
	}))
	t.Cleanup(srv.Close)

	repo, err := name.NewRepository(strings.TrimPrefix(srv.URL, "http://") + "/test-repo")
	if err != nil {
		t.Fatal(err)
	}
	return repo, rec
}

// assertOneSignBundle checks that exactly one sign-predicate bundle is
// attached to d and that its statement names d as the subject.
func assertOneSignBundle(t *testing.T, d name.Digest) {
	t.Helper()

	statements := signBundleStatements(t, d)
	if len(statements) != 1 {
		t.Fatalf("got %d sign bundles for %s, want 1", len(statements), d)
	}
	statement := &intotov1.Statement{}
	if err := protojson.Unmarshal(statements[0], statement); err != nil {
		t.Fatalf("unmarshaling statement for %s: %v", d, err)
	}
	if got := len(statement.Subject); got != 1 {
		t.Fatalf("got %d statement subjects for %s, want 1", got, d)
	}
	if got, want := "sha256:"+statement.Subject[0].Digest["sha256"], d.DigestStr(); got != want {
		t.Errorf("statement subject = %s, want %s", got, want)
	}
}

// TestSignBundleDigestSignsUnpushedSubjectWithoutFetching pins the contract
// that distinguishes SignBundleDigest from SignBundle: it signs a digest whose
// manifest is not in the registry yet and never reads the subject manifest,
// so a caller may sign while the push is still in flight. The referrer's
// subject is the caller's descriptor, verbatim.
func TestSignBundleDigestSignsUnpushedSubjectWithoutFetching(t *testing.T) {
	ctx := context.Background()

	for _, referrersSupport := range []bool{true, false} {
		t.Run(fmt.Sprintf("referrersSupport=%t", referrersSupport), func(t *testing.T) {
			repo, rec := newRecordingTestRepo(t, referrersSupport)

			// Deliberately not pushed: the subject exists only as a digest.
			img, err := random.Image(1024, 1)
			if err != nil {
				t.Fatal(err)
			}
			desc, err := partial.Descriptor(img)
			if err != nil {
				t.Fatal(err)
			}
			// Fields a registry HEAD would not return, so the assertion below
			// tells verbatim apart from resolved.
			desc.Annotations = map[string]string{"org.example": "verbatim"}
			d := repo.Digest(desc.Digest.String())

			signer := &fakeContentSigner{t: t}
			if err := signBundleDigest(ctx, SkipSame, nil, signer, d, *desc, nil, nil); err != nil {
				t.Fatalf("signBundleDigest() = %v", err)
			}
			assertOneSignBundle(t, d)
			for _, s := range signBundleSubjects(t, d) {
				if s == nil || !reflect.DeepEqual(*s, *desc) {
					t.Errorf("referrer subject = %+v, want %+v", s, *desc)
				}
			}
			if signer.calls != 1 {
				t.Errorf("got %d sign operations, want 1", signer.calls)
			}

			// A SKIPSAME re-run finds the bundle in place and signs nothing.
			signer.calls = 0
			if err := signBundleDigest(ctx, SkipSame, nil, signer, d, *desc, nil, nil); err != nil {
				t.Fatalf("signBundleDigest() re-run = %v", err)
			}
			if signer.calls != 0 {
				t.Errorf("re-run performed %d sign operations, want 0", signer.calls)
			}
			assertOneSignBundle(t, d)

			// REPLACE re-signs and still converges on one bundle.
			signer.calls = 0
			if err := signBundleDigest(ctx, Replace, nil, signer, d, *desc, nil, nil); err != nil {
				t.Fatalf("signBundleDigest() REPLACE = %v", err)
			}
			if signer.calls != 1 {
				t.Errorf("REPLACE run performed %d sign operations, want 1", signer.calls)
			}
			assertOneSignBundle(t, d)

			// None of the three runs read the subject manifest.
			if reads := rec.subjectRequests(d, http.MethodGet, http.MethodHead); len(reads) != 0 {
				t.Errorf("subject manifest was read: %v", reads)
			}

			// Once the publish lands, the bundle is attached to the real
			// manifest: the registry indexes referrers by the subject digest.
			if err := remote.Write(repo.Tag("latest"), img); err != nil {
				t.Fatal(err)
			}
			assertOneSignBundle(t, d)
		})
	}
}

// TestSignBundleDigestDoesNotWalkIndex is the counterpart of
// TestSignBundleWalksIndexChildren: handed an index, SignBundleDigest signs
// the index alone and leaves its children untouched and unread. Callers that
// enumerate their own children sign each one explicitly.
func TestSignBundleDigestDoesNotWalkIndex(t *testing.T) {
	ctx := context.Background()
	repo, rec := newRecordingTestRepo(t, true)

	idx, err := random.Index(1024, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(repo.Tag("latest"), idx); err != nil {
		t.Fatal(err)
	}
	desc, err := partial.Descriptor(idx)
	if err != nil {
		t.Fatal(err)
	}
	im, err := idx.IndexManifest()
	if err != nil {
		t.Fatal(err)
	}
	d := repo.Digest(desc.Digest.String())
	children := make([]name.Digest, 0, len(im.Manifests))
	for _, m := range im.Manifests {
		children = append(children, repo.Digest(m.Digest.String()))
	}
	// WriteIndex above probes manifests before pushing; only the code under
	// test's traffic is of interest.
	rec.reset()

	signer := &fakeContentSigner{t: t}
	if err := signBundleDigest(ctx, SkipSame, nil, signer, d, *desc, nil, nil); err != nil {
		t.Fatalf("signBundleDigest() = %v", err)
	}
	assertOneSignBundle(t, d)
	if signer.calls != 1 {
		t.Errorf("got %d sign operations, want 1", signer.calls)
	}
	for _, c := range children {
		if got := len(signBundleStatements(t, c)); got != 0 {
			t.Errorf("got %d sign bundles for child %s, want 0", got, c)
		}
		if reads := rec.subjectRequests(c, http.MethodGet, http.MethodHead); len(reads) != 0 {
			t.Errorf("child manifest %s was read: %v", c, reads)
		}
	}
	if reads := rec.subjectRequests(d, http.MethodGet, http.MethodHead); len(reads) != 0 {
		t.Errorf("index manifest was read: %v", reads)
	}
}
