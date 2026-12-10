package secant

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/types"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	ctypes "github.com/sigstore/cosign/v3/pkg/types"
	"github.com/sigstore/sigstore-go/pkg/sign"
)

// faultyRegistry is an in-memory registry that can be told to fail a class of
// requests, and records every request it serves.
type faultyRegistry struct {
	recordingRegistry

	mu     sync.Mutex
	fail   func(*http.Request) bool
	status int
	before func(*http.Request)
	after  func(*http.Request)
}

// hooking calls before with every request before it is served and after once
// it has been, until it is called again. Either may be nil. before may block
// to hold a request.
func (f *faultyRegistry) hooking(before, after func(*http.Request)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.before, f.after = before, after
}

func (f *faultyRegistry) hooks() (before, after func(*http.Request)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.before, f.after
}

// failing makes the registry answer every request that matches with a 403,
// which go-containerregistry does not retry, until it is called again. nil
// fails nothing.
func (f *faultyRegistry) failing(match func(*http.Request) bool) {
	f.failingWith(http.StatusForbidden, match)
}

// failingWith is failing with the given status instead of 403.
func (f *faultyRegistry) failingWith(status int, match func(*http.Request) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail, f.status = match, status
}

// shouldFail returns the status to answer req with, or 0 to serve it.
func (f *faultyRegistry) shouldFail(req *http.Request) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil && f.fail(req) {
		return f.status
	}
	return 0
}

func newFaultyTestRepo(t *testing.T, referrersSupport bool) (name.Repository, *faultyRegistry) {
	t.Helper()

	f := &faultyRegistry{}
	reg := registry.New(registry.WithReferrersSupport(referrersSupport))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		f.record(req)
		before, after := f.hooks()
		if before != nil {
			before(req)
		}
		if status := f.shouldFail(req); status != 0 {
			http.Error(w, "injected failure", status)
			return
		}
		reg.ServeHTTP(w, req)
		if after != nil {
			after(req)
		}
	}))
	t.Cleanup(srv.Close)

	repo, err := name.NewRepository(strings.TrimPrefix(srv.URL, "http://") + "/test-repo")
	if err != nil {
		t.Fatal(err)
	}
	return repo, f
}

// referrerManifestPut matches the PUT of a referrer manifest, which is
// addressed by digest (subject images and fallback indexes are PUT by tag).
func referrerManifestPut(req *http.Request) bool {
	return req.Method == http.MethodPut && strings.Contains(req.URL.Path, "/manifests/sha256:")
}

func manifestDelete(req *http.Request) bool {
	return req.Method == http.MethodDelete
}

// failingContentSigner fails every sign, as an unreachable Fulcio, Rekor or
// timestamp authority would.
type failingContentSigner struct {
	t     *testing.T
	calls int
}

var errInjectedSign = errors.New("injected sign failure")

func (f *failingContentSigner) SignContent(context.Context, sign.Content) ([]byte, error) {
	f.calls++
	return nil, errInjectedSign
}

func (f *failingContentSigner) signerIdentity(context.Context) (certIdentity, error) {
	return testIdentity(f.t, defaultTestSigner)()
}

// signWith signs subjects with a sign statement carrying annotations.
func signWith(ctx context.Context, conflict string, annotations map[string]any, signer contentSigner, subjects []BundleSubject) error {
	return signBundleStatement(ctx, conflict, annotations, signer, subjects, nil, nil)
}

// attestWith attests digest with one SBOM statement whose predicate is body.
func attestWith(t *testing.T, ctx context.Context, conflict string, signer contentSigner, d name.Digest, body string) error {
	t.Helper()
	stmt, err := NewStatement(d, strings.NewReader(body), testSBOMType)
	if err != nil {
		t.Fatal(err)
	}
	withSubjectDescriptors(t, []*types.Statement{stmt})
	return attestBundle(ctx, conflict, []*types.Statement{stmt}, signer, nil)
}

const testSBOMType = "https://spdx.dev/Document"

// wantPayloads fails the test unless the bundles of predicateType on d carry
// exactly the given payloads, in any order.
func wantPayloads(t *testing.T, d name.Digest, predicateType string, want ...[]byte) {
	t.Helper()
	got := bundlePayloads(t, d, predicateType)
	if len(got) != len(want) {
		t.Fatalf("%s: got %d %s bundles, want %d", d.DigestStr(), len(got), predicateType, len(want))
	}
	for _, w := range want {
		found := false
		for _, g := range got {
			if bytes.Equal(g, w) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no %s bundle with payload %s", d.DigestStr(), predicateType, w)
		}
	}
}

// wantOneSignBundle fails the test unless d carries exactly one sign bundle.
func wantOneSignBundle(t *testing.T, d name.Digest) {
	t.Helper()
	if payloads := bundlePayloads(t, d, ctypes.CosignSignPredicateType); len(payloads) != 1 {
		t.Fatalf("%s: got %d sign bundles, want 1", d.DigestStr(), len(payloads))
	}
}

// TestSupersedeWritesBeforeDeleting pins the order of a SKIPSAME or REPLACE
// supersede: the previous bundle for a predicate type is deleted only after
// its replacement is written. A failed sign or write leaves it in place, and a
// failed delete leaves both, which the next run converges. It covers the sign
// path with one subject and with a multi-subject statement, and the attest
// path, on registries with and without the native Referrers API.
func TestSupersedeWritesBeforeDeleting(t *testing.T) {
	ctx := context.Background()
	oldAnno := map[string]any{"build": "old"}
	newAnno := map[string]any{"build": "new"}

	type path struct {
		name     string
		subjects int
		// run writes the old bundles, or when superseding the ones that supersede
		// them.
		run func(t *testing.T, conflict string, signer contentSigner, digests []name.Digest, superseding bool) error
		pt  string
	}
	signRun := func(t *testing.T, conflict string, signer contentSigner, digests []name.Digest, superseding bool) error {
		anno := oldAnno
		if superseding {
			anno = newAnno
		}
		return signWith(ctx, conflict, anno, signer, testSubjects(t, digests))
	}
	attestRun := func(t *testing.T, conflict string, signer contentSigner, digests []name.Digest, superseding bool) error {
		body := `{"sbom":"old"}`
		if superseding {
			body = `{"sbom":"new"}`
		}
		return attestWith(t, ctx, conflict, signer, digests[0], body)
	}
	paths := []path{
		{name: "sign", subjects: 1, run: signRun, pt: ctypes.CosignSignPredicateType},
		{name: "sign multi-subject", subjects: 3, run: signRun, pt: ctypes.CosignSignPredicateType},
		{name: "attest", subjects: 1, run: attestRun, pt: testSBOMType},
	}

	for _, referrersSupport := range []bool{true, false} {
		topology := "fallback tag index"
		if referrersSupport {
			topology = "native referrers api"
		}
		for _, p := range paths {
			for _, conflict := range []string{SkipSame, Replace} {
				// setup seeds every subject with an old bundle and returns
				// the digests and each one's old payload.
				setup := func(t *testing.T) ([]name.Digest, *faultyRegistry, [][]byte) {
					t.Helper()
					repo, reg := newFaultyTestRepo(t, referrersSupport)
					digests := testDigests(t, repo, "c", p.subjects)
					if err := p.run(t, conflict, &fakeContentSigner{t: t}, digests, false); err != nil {
						t.Fatalf("seeding old bundle: %v", err)
					}
					old := make([][]byte, len(digests))
					for i, d := range digests {
						old[i] = bundlePayloads(t, d, p.pt)[0]
						wantPayloads(t, d, p.pt, old[i])
					}
					return digests, reg, old
				}

				prefix := topology + "/" + p.name + "/" + conflict

				t.Run(prefix+"/sign failure keeps old bundle", func(t *testing.T) {
					digests, reg, old := setup(t)
					reg.reset()
					signer := &failingContentSigner{t: t}
					if err := p.run(t, conflict, signer, digests, true); !errors.Is(err, errInjectedSign) {
						t.Fatalf("got error %v, want the sign failure", err)
					}
					if signer.calls == 0 {
						t.Fatal("the new bundle was never signed, so the failure was not after conflict detection")
					}
					if dels := reg.requestsContaining("DELETE "); len(dels) != 0 {
						t.Errorf("a failed sign deleted referrers: %v", dels)
					}
					for i, d := range digests {
						wantPayloads(t, d, p.pt, old[i])
						assertFallbackIndexConsistent(t, d)
					}
				})

				t.Run(prefix+"/write failure keeps old bundle", func(t *testing.T) {
					digests, reg, old := setup(t)
					reg.failing(referrerManifestPut)
					signer := &fakeContentSigner{t: t}
					if err := p.run(t, conflict, signer, digests, true); err == nil {
						t.Fatal("expected the write failure to be reported")
					}
					reg.failing(nil)
					if signer.calls != 1 {
						t.Fatalf("signed %d times, want 1", signer.calls)
					}
					for i, d := range digests {
						wantPayloads(t, d, p.pt, old[i])
						assertFallbackIndexConsistent(t, d)
					}
				})

				t.Run(prefix+"/delete failure keeps both and converges", func(t *testing.T) {
					digests, reg, old := setup(t)
					reg.failing(manifestDelete)
					err := p.run(t, conflict, &fakeContentSigner{t: t}, digests, true)
					var retireErr *RetireError
					if !errors.As(err, &retireErr) {
						t.Fatalf("got error %v, want a *RetireError", err)
					}
					if len(retireErr.Failures) != len(digests) {
						t.Fatalf("got %d failed deletes, want %d", len(retireErr.Failures), len(digests))
					}
					reg.failing(nil)
					fresh := make([][]byte, len(digests))
					for i, d := range digests {
						got := bundlePayloads(t, d, p.pt)
						if len(got) != 2 {
							t.Fatalf("%s: got %d bundles after a failed delete, want the old and the new", d.DigestStr(), len(got))
						}
						for _, g := range got {
							if !bytes.Equal(g, old[i]) {
								fresh[i] = g
							}
						}
						if fresh[i] == nil {
							t.Fatalf("%s: the new bundle was not written", d.DigestStr())
						}
						assertFallbackIndexConsistent(t, d)
					}

					// The next run converges on the new bundle alone.
					// SKIPSAME keeps the bundle already written without
					// signing again.
					signer := &fakeContentSigner{t: t}
					if err := p.run(t, conflict, signer, digests, true); err != nil {
						t.Fatalf("converging run: %v", err)
					}
					for i, d := range digests {
						if conflict == SkipSame {
							wantPayloads(t, d, p.pt, fresh[i])
						} else if got := bundlePayloads(t, d, p.pt); len(got) != 1 || bytes.Equal(got[0], old[i]) {
							t.Errorf("%s: REPLACE left %d bundles, want only a new one", d.DigestStr(), len(got))
						}
						assertFallbackIndexConsistent(t, d)
					}
					if wantCalls := map[string]int{SkipSame: 0, Replace: 1}[conflict]; signer.calls != wantCalls {
						t.Errorf("converging run signed %d times, want %d", signer.calls, wantCalls)
					}
				})

				t.Run(prefix+"/success replaces old bundle", func(t *testing.T) {
					digests, _, old := setup(t)
					if err := p.run(t, conflict, &fakeContentSigner{t: t}, digests, true); err != nil {
						t.Fatal(err)
					}
					for i, d := range digests {
						got := bundlePayloads(t, d, p.pt)
						if len(got) != 1 || bytes.Equal(got[0], old[i]) {
							t.Errorf("%s: got %d bundles, want only the new one", d.DigestStr(), len(got))
						}
						assertFallbackIndexConsistent(t, d)
					}
				})
			}
		}
	}
}

// TestSupersedeSkipsFallbackTagOnNativeReferrers pins that on a registry with
// the native Referrers API a supersede neither reads nor writes the
// sha256-<subject> tag, even when that tag answers — as on a registry that
// serves it synthetically.
func TestSupersedeSkipsFallbackTagOnNativeReferrers(t *testing.T) {
	ctx := context.Background()
	repo, reg := newFaultyTestRepo(t, true)
	d := testDigests(t, repo, "d", 1)[0]

	// A sha256-<subject> tag that answers 200 with an index listing nothing.
	tag := d.Context().Tag(strings.Replace(d.DigestStr(), ":", "-", 1))
	if err := remote.WriteIndex(tag, mutate.IndexMediaType(empty.Index, "application/vnd.oci.image.index.v1+json")); err != nil {
		t.Fatal(err)
	}

	subjects := testSubjects(t, []name.Digest{d})
	for _, conflict := range []string{SkipSame, Replace} {
		if err := signWith(ctx, conflict, map[string]any{"run": conflict + "-1"}, &fakeContentSigner{t: t}, subjects); err != nil {
			t.Fatal(err)
		}
		reg.reset()
		if err := signWith(ctx, conflict, map[string]any{"run": conflict + "-2"}, &fakeContentSigner{t: t}, subjects); err != nil {
			t.Fatal(err)
		}
		if got := reg.requestsContaining("DELETE "); len(got) != 1 {
			t.Fatalf("%s: got deletes %v, want the superseded bundle's", conflict, got)
		}
		if got := reg.requestsContaining("/manifests/" + tag.TagStr()); len(got) != 0 {
			t.Errorf("%s: supersede touched the fallback tag: %v", conflict, got)
		}
		wantOneSignBundle(t, d)
	}
}

// TestSupersedeKeepsFallbackIndexConsistent pins that without the native
// Referrers API the fallback index ends a supersede listing exactly the new
// bundle.
func TestSupersedeKeepsFallbackIndexConsistent(t *testing.T) {
	ctx := context.Background()
	repo, _ := newFaultyTestRepo(t, false)
	d := testDigests(t, repo, "e", 1)[0]
	subjects := testSubjects(t, []name.Digest{d})

	for i, conflict := range []string{SkipSame, Replace, SkipSame} {
		if err := signWith(ctx, conflict, map[string]any{"run": float64(i)}, &fakeContentSigner{t: t}, subjects); err != nil {
			t.Fatal(err)
		}
		assertFallbackIndexConsistent(t, d)
		idx, err := remote.Index(d.Context().Tag(strings.Replace(d.DigestStr(), ":", "-", 1)))
		if err != nil {
			t.Fatal(err)
		}
		im, err := idx.IndexManifest()
		if err != nil {
			t.Fatal(err)
		}
		if len(im.Manifests) != 1 {
			t.Fatalf("run %d (%s): fallback index lists %d referrers, want 1", i, conflict, len(im.Manifests))
		}
		wantOneSignBundle(t, d)
	}
}

// TestHasReferrersAPI pins the probe pruneFallbackReferrers relies on,
// including the go-containerregistry error message it matches.
func TestHasReferrersAPI(t *testing.T) {
	for _, native := range []bool{true, false} {
		repo, _ := newFaultyTestRepo(t, native)
		// The in-memory registry answers 404 for any path of a repository
		// that holds nothing yet, so give it something.
		img, err := random.Image(16, 1)
		if err != nil {
			t.Fatal(err)
		}
		pushImage(t, repo, img)
		d := testDigests(t, repo, "f", 1)[0]
		got, err := hasReferrersAPI(d, nil)
		if err != nil {
			t.Fatalf("native=%v: %v", native, err)
		}
		if got != native {
			t.Errorf("hasReferrersAPI() = %v, want %v", got, native)
		}
	}

	// Any other failure is an error, not a verdict.
	repo, reg := newFaultyTestRepo(t, true)
	reg.failing(func(*http.Request) bool { return true })
	if _, err := hasReferrersAPI(testDigests(t, repo, "f", 1)[0], nil); err == nil {
		t.Error("hasReferrersAPI() succeeded against a failing registry")
	}
}

// TestSupersedeRecoversFromDanglingFallbackEntry pins that a fallback index
// left listing a deleted referrer, as by a delete whose prune then failed,
// does not block the next supersede. The write re-PUTs the index, and the
// in-memory registry, like any that validates index members, rejects one that
// names a missing manifest, so the entry must be pruned before the write.
func TestSupersedeRecoversFromDanglingFallbackEntry(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		pt   string
		run  func(t *testing.T, conflict string, d name.Digest, n int) error
	}{
		{"sign", ctypes.CosignSignPredicateType, func(t *testing.T, conflict string, d name.Digest, n int) error {
			return signWith(ctx, conflict, map[string]any{"run": float64(n)}, &fakeContentSigner{t: t}, testSubjects(t, []name.Digest{d}))
		}},
		{"attest", testSBOMType, func(t *testing.T, conflict string, d name.Digest, n int) error {
			return attestWith(t, ctx, conflict, &fakeContentSigner{t: t}, d, fmt.Sprintf(`{"run":%d}`, n))
		}},
	} {
		for _, conflict := range []string{SkipSame, Replace} {
			t.Run(tc.name+"/"+conflict, func(t *testing.T) {
				repo, _ := newFaultyTestRepo(t, false)
				d := testDigests(t, repo, "a", 1)[0]
				if err := tc.run(t, conflict, d, 1); err != nil {
					t.Fatal(err)
				}
				matching, err := matchingBundleReferrers(d, tc.pt, nil)
				if err != nil || len(matching) != 1 {
					t.Fatalf("got %d referrers (%v), want 1", len(matching), err)
				}
				// Delete without pruning the fallback index.
				if err := remote.Delete(d.Digest(matching[0].Digest.String())); err != nil {
					t.Fatal(err)
				}

				if err := tc.run(t, conflict, d, 2); err != nil {
					t.Fatalf("supersede over a dangling fallback entry: %v", err)
				}
				if got := len(bundlePayloads(t, d, tc.pt)); got != 1 {
					t.Errorf("got %d bundles, want 1", got)
				}
				assertFallbackIndexConsistent(t, d)
			})
		}
	}
}
