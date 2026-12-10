package secant

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/types"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	ctypes "github.com/sigstore/cosign/v3/pkg/types"
)

// deleteOf matches the DELETE of any of the given referrers.
func deleteOf(refs ...v1.Hash) func(*http.Request) bool {
	return func(req *http.Request) bool {
		if req.Method != http.MethodDelete {
			return false
		}
		for _, h := range refs {
			if strings.HasSuffix(req.URL.Path, "/manifests/"+h.String()) {
				return true
			}
		}
		return false
	}
}

// referrerDigests returns the digests of d's bundle referrers of predicateType.
func referrerDigests(t *testing.T, d name.Digest, predicateType string) []v1.Hash {
	t.Helper()
	matching, err := matchingBundleReferrers(d, predicateType, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]v1.Hash, 0, len(matching))
	for _, m := range matching {
		out = append(out, m.Digest)
	}
	return out
}

// wantRetireError fails the test unless err is a *RetireError and returns it.
func wantRetireError(t *testing.T, err error) *RetireError {
	t.Helper()
	var re *RetireError
	if !errors.As(err, &re) {
		t.Fatalf("got error %v, want a *RetireError", err)
	}
	return re
}

// wantNoRetireError fails the test unless err is non-nil and errors.As finds
// no *RetireError in it.
func wantNoRetireError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("got no error")
	}
	if _, ok := errors.AsType[*RetireError](err); ok {
		t.Fatalf("got a *RetireError (%v), want another error", err)
	}
}

// wantFailures fails the test unless re lists exactly the given subject and
// referrer pairs, in any order, each with status.
func wantFailures(t *testing.T, re *RetireError, status int, want map[v1.Hash]name.Digest) {
	t.Helper()
	if len(re.Failures) != len(want) {
		t.Fatalf("got %d failed deletes (%v), want %d", len(re.Failures), re, len(want))
	}
	for _, f := range re.Failures {
		subject, ok := want[f.Referrer]
		if !ok {
			t.Errorf("unexpected failed delete of %s", f.Referrer)
			continue
		}
		if f.Subject.String() != subject.String() {
			t.Errorf("failed delete of %s names subject %s, want %s", f.Referrer, f.Subject, subject)
		}
		if f.StatusCode != status {
			t.Errorf("failed delete of %s has status %d, want %d", f.Referrer, f.StatusCode, status)
		}
		if f.Err == nil {
			t.Errorf("failed delete of %s carries no error", f.Referrer)
		}
	}
}

func signRunWith(ctx context.Context, conflict string, anno map[string]any, signer contentSigner, subjects []BundleSubject, ropt []remote.Option) error {
	return signBundleStatement(ctx, conflict, anno, signer, subjects, ropt, []ociremote.Option{ociremote.WithRemoteOptions(ropt...)})
}

// oneAtATime makes attestBundle sign one statement at a time, which
// fakeContentSigner needs: its call count is not safe for concurrent use.
func oneAtATime(t *testing.T) {
	old := AttestConcurrency
	t.Cleanup(func() { AttestConcurrency = old })
	AttestConcurrency = 1
}

func sbomStatement(t *testing.T, d name.Digest, predicateType, body string) *types.Statement {
	t.Helper()
	stmt, err := NewStatement(d, strings.NewReader(body), predicateType)
	if err != nil {
		t.Fatal(err)
	}
	withSubjectDescriptors(t, []*types.Statement{stmt})
	return stmt
}

// TestRetireErrorStatus pins that a refused delete of a superseded bundle is a
// *RetireError carrying the registry's status, the subject and the referrer,
// with the new bundle written and both listed.
func TestRetireErrorStatus(t *testing.T) {
	ctx := context.Background()
	for _, referrersSupport := range []bool{true, false} {
		for _, op := range []string{"sign", "attest"} {
			pt := ctypes.CosignSignPredicateType
			if op == "attest" {
				pt = testSBOMType
			}
			run := func(t *testing.T, conflict string, d name.Digest, n int, ropt []remote.Option) error {
				if op == "sign" {
					return signRunWith(ctx, conflict, map[string]any{"run": float64(n)}, &fakeContentSigner{t: t}, testSubjects(t, []name.Digest{d}), ropt)
				}
				stmt := sbomStatement(t, d, testSBOMType, fmt.Sprintf(`{"run":%d}`, n))
				return attestBundle(ctx, conflict, []*types.Statement{stmt}, &fakeContentSigner{t: t}, ropt)
			}
			for _, conflict := range []string{SkipSame, Replace} {
				for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusMethodNotAllowed, http.StatusInternalServerError} {
					t.Run(fmt.Sprintf("referrers=%t/%s/%s/%d", referrersSupport, op, conflict, status), func(t *testing.T) {
						repo, reg := newFaultyTestRepo(t, referrersSupport)
						d := testDigests(t, repo, "a", 1)[0]
						if err := run(t, conflict, d, 1, nil); err != nil {
							t.Fatal(err)
						}
						old := referrerDigests(t, d, pt)
						if len(old) != 1 {
							t.Fatalf("seeded %d bundles, want 1", len(old))
						}

						reg.failingWith(status, manifestDelete)
						// No retries, so a 500 fails at once.
						ropt := []remote.Option{remote.WithRetryStatusCodes()}
						re := wantRetireError(t, run(t, conflict, d, 2, ropt))
						reg.failing(nil)
						wantFailures(t, re, status, map[v1.Hash]name.Digest{old[0]: d})
						if got := referrerDigests(t, d, pt); len(got) != 2 {
							t.Fatalf("got %d bundles after a refused delete, want the old and the new", len(got))
						}
						assertFallbackIndexConsistent(t, d)
					})
				}
			}
		}
	}
}

// failDeleteTransport fails every DELETE before it reaches the registry.
type failDeleteTransport struct{ inner http.RoundTripper }

var errNoResponse = errors.New("injected connection failure")

func (f failDeleteTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Method == http.MethodDelete {
		return nil, errNoResponse
	}
	return f.inner.RoundTrip(req)
}

// TestRetireErrorNoResponse pins that a delete that got no HTTP response is a
// *RetireError with status 0 whose underlying error is reachable.
func TestRetireErrorNoResponse(t *testing.T) {
	ctx := context.Background()
	repo, _ := newFaultyTestRepo(t, false)
	d := testDigests(t, repo, "b", 1)[0]
	subjects := testSubjects(t, []name.Digest{d})
	if err := signWith(ctx, Replace, map[string]any{"run": "1"}, &fakeContentSigner{t: t}, subjects); err != nil {
		t.Fatal(err)
	}
	old := referrerDigests(t, d, ctypes.CosignSignPredicateType)

	ropt := []remote.Option{remote.WithTransport(failDeleteTransport{inner: http.DefaultTransport})}
	err := signRunWith(ctx, Replace, map[string]any{"run": "2"}, &fakeContentSigner{t: t}, subjects, ropt)
	re := wantRetireError(t, err)
	wantFailures(t, re, 0, map[v1.Hash]name.Digest{old[0]: d})
	if !errors.Is(err, errNoResponse) {
		t.Errorf("errors.Is(%v, errNoResponse) = false", err)
	}
	if got := referrerDigests(t, d, ctypes.CosignSignPredicateType); len(got) != 2 {
		t.Errorf("got %d bundles, want 2", len(got))
	}
}

// TestRetireErrorMultiStatement pins that a refused delete for one statement
// of a subject does not skip the subject's later statements, and that every
// refused delete is reported.
func TestRetireErrorMultiStatement(t *testing.T) {
	oneAtATime(t)
	ctx := context.Background()
	pts := []string{"https://example.test/a", "https://example.test/b", "https://example.test/c"}
	for _, referrersSupport := range []bool{true, false} {
		t.Run(fmt.Sprintf("referrers=%t", referrersSupport), func(t *testing.T) {
			repo, reg := newFaultyTestRepo(t, referrersSupport)
			d := testDigests(t, repo, "c", 1)[0]
			stmts := func(n int) []*types.Statement {
				out := make([]*types.Statement, len(pts))
				for i, pt := range pts {
					out[i] = sbomStatement(t, d, pt, fmt.Sprintf(`{"run":%d}`, n))
				}
				return out
			}
			if err := attestBundle(ctx, Replace, stmts(1), &fakeContentSigner{t: t}, nil); err != nil {
				t.Fatal(err)
			}
			old := make([]v1.Hash, len(pts))
			for i, pt := range pts {
				old[i] = referrerDigests(t, d, pt)[0]
			}

			// Refuse the deletes for the first and last statements.
			reg.failing(deleteOf(old[0], old[2]))
			re := wantRetireError(t, attestBundle(ctx, Replace, stmts(2), &fakeContentSigner{t: t}, nil))
			reg.failing(nil)
			wantFailures(t, re, http.StatusForbidden, map[v1.Hash]name.Digest{old[0]: d, old[2]: d})

			for i, pt := range pts {
				want := map[int]int{0: 2, 1: 1, 2: 2}[i]
				got := referrerDigests(t, d, pt)
				if len(got) != want {
					t.Errorf("%s: got %d bundles, want %d", pt, len(got), want)
				}
				found := false
				for _, h := range got {
					found = found || h != old[i]
				}
				if !found {
					t.Errorf("%s: new bundle not written", pt)
				}
			}
			assertFallbackIndexConsistent(t, d)
		})
	}
}

// TestRetireErrorMultiSubjectAttest pins that one subject's refused delete
// neither cancels nor skips the other subjects of an AttestBundle call.
func TestRetireErrorMultiSubjectAttest(t *testing.T) {
	// One subject at a time, the refused one first, so a stop would keep
	// the queued subjects from starting.
	oneAtATime(t)
	ctx := context.Background()
	repo, reg := newFaultyTestRepo(t, false)
	digests := testDigests(t, repo, "d", 4)
	stmts := func(n int) []*types.Statement {
		out := make([]*types.Statement, len(digests))
		for i, d := range digests {
			out[i] = sbomStatement(t, d, testSBOMType, fmt.Sprintf(`{"run":%d,"i":%d}`, n, i))
		}
		return out
	}
	if err := attestBundle(ctx, Replace, stmts(1), &fakeContentSigner{t: t}, nil); err != nil {
		t.Fatal(err)
	}
	refused := referrerDigests(t, digests[0], testSBOMType)[0]

	reg.failing(deleteOf(refused))
	signer := &fakeContentSigner{t: t}
	re := wantRetireError(t, attestBundle(ctx, Replace, stmts(2), signer, nil))
	reg.failing(nil)
	wantFailures(t, re, http.StatusForbidden, map[v1.Hash]name.Digest{refused: digests[0]})
	if signer.calls != len(digests) {
		t.Errorf("signed %d times, want %d", signer.calls, len(digests))
	}
	for i, d := range digests {
		want := 1
		if i == 0 {
			want = 2
		}
		if got := len(bundlePayloads(t, d, testSBOMType)); got != want {
			t.Errorf("%s: got %d bundles, want %d", d.DigestStr(), got, want)
		}
	}
}

// TestRetireErrorSignBundleWalk pins that a refused delete on an index does
// not skip its platform manifests, and one on an image does not skip the
// images after it.
func TestRetireErrorSignBundleWalk(t *testing.T) {
	ctx := context.Background()
	for _, referrersSupport := range []bool{true, false} {
		t.Run(fmt.Sprintf("referrers=%t", referrersSupport), func(t *testing.T) {
			repo, reg := newFaultyTestRepo(t, referrersSupport)

			idx, err := random.Index(1024, 1, 2)
			if err != nil {
				t.Fatal(err)
			}
			if err := remote.WriteIndex(repo.Tag("idx"), idx); err != nil {
				t.Fatal(err)
			}
			ih, err := idx.Digest()
			if err != nil {
				t.Fatal(err)
			}
			im, err := idx.IndexManifest()
			if err != nil {
				t.Fatal(err)
			}
			img, err := random.Image(1024, 1)
			if err != nil {
				t.Fatal(err)
			}
			imgDigest := pushImage(t, repo, img)

			indexDigest := repo.Digest(ih.String())
			children := make([]name.Digest, 0, len(im.Manifests))
			for _, m := range im.Manifests {
				children = append(children, repo.Digest(m.Digest.String()))
			}
			imgs := []name.Digest{indexDigest, imgDigest}
			all := append(append([]name.Digest{indexDigest}, children...), imgDigest)

			if err := signBundle(ctx, Replace, map[string]any{"run": "1"}, &fakeContentSigner{t: t}, imgs, nil); err != nil {
				t.Fatal(err)
			}
			old := map[string]v1.Hash{}
			for _, d := range all {
				old[d.String()] = referrerDigests(t, d, ctypes.CosignSignPredicateType)[0]
			}

			// The walk visits the index first, and the index is the first image.
			reg.failing(deleteOf(old[indexDigest.String()]))
			signer := &fakeContentSigner{t: t}
			re := wantRetireError(t, signBundle(ctx, Replace, map[string]any{"run": "2"}, signer, imgs, nil))
			reg.failing(nil)
			wantFailures(t, re, http.StatusForbidden, map[v1.Hash]name.Digest{old[indexDigest.String()]: indexDigest})
			if signer.calls != len(all) {
				t.Errorf("signed %d times, want %d", signer.calls, len(all))
			}
			for _, d := range all {
				got := referrerDigests(t, d, ctypes.CosignSignPredicateType)
				want := 1
				if d.String() == indexDigest.String() {
					want = 2
				}
				if len(got) != want {
					t.Errorf("%s: got %d bundles, want %d", d.DigestStr(), len(got), want)
				}
				if want == 1 && got[0] == old[d.String()] {
					t.Errorf("%s: not re-signed", d.DigestStr())
				}
				assertFallbackIndexConsistent(t, d)
			}
		})
	}
}

// TestRetireErrorBesideWriteFailure pins that a write failure on one subject
// of SignBundleDigests is returned as itself, even when another subject's
// delete was refused, and is never mistaken for a *RetireError.
func TestRetireErrorBesideWriteFailure(t *testing.T) {
	ctx := context.Background()
	repo, reg := newFaultyTestRepo(t, false)
	digests := testDigests(t, repo, "e", 2)
	subjects := testSubjects(t, digests)
	if err := signWith(ctx, Replace, map[string]any{"run": "1"}, &fakeContentSigner{t: t}, subjects); err != nil {
		t.Fatal(err)
	}
	refused := referrerDigests(t, digests[0], ctypes.CosignSignPredicateType)[0]

	// The second subject's write fails on its fallback-tag index.
	tagPut := "/manifests/" + strings.Replace(digests[1].DigestStr(), ":", "-", 1)
	refuse := deleteOf(refused)
	reg.failing(func(req *http.Request) bool {
		return refuse(req) || (req.Method == http.MethodPut && strings.HasSuffix(req.URL.Path, tagPut))
	})
	err := signWith(ctx, Replace, map[string]any{"run": "2"}, &fakeContentSigner{t: t}, subjects)
	reg.failing(nil)
	wantNoRetireError(t, err)
	if !strings.Contains(err.Error(), "writing sign bundle for "+fmt.Sprintf("%q", digests[1].String())) {
		t.Errorf("error %v does not report the write failure", err)
	}
	if got := len(referrerDigests(t, digests[0], ctypes.CosignSignPredicateType)); got != 2 {
		t.Errorf("first subject: got %d bundles, want 2", got)
	}
}

// TestRetireErrorConverges pins that a run while deletes are still refused
// writes its bundle and reports both leftovers, and that the run after deletes
// are allowed converges on one bundle.
func TestRetireErrorConverges(t *testing.T) {
	ctx := context.Background()
	for _, referrersSupport := range []bool{true, false} {
		for _, conflict := range []string{SkipSame, Replace} {
			t.Run(fmt.Sprintf("referrers=%t/%s", referrersSupport, conflict), func(t *testing.T) {
				repo, reg := newFaultyTestRepo(t, referrersSupport)
				d := testDigests(t, repo, "f", 1)[0]
				subjects := testSubjects(t, []name.Digest{d})
				run := func(n int) error {
					return signWith(ctx, conflict, map[string]any{"run": float64(n)}, &fakeContentSigner{t: t}, subjects)
				}
				if err := run(1); err != nil {
					t.Fatal(err)
				}
				reg.failing(manifestDelete)
				_ = wantRetireError(t, run(2))
				assertFallbackIndexConsistent(t, d)
				leftovers := referrerDigests(t, d, ctypes.CosignSignPredicateType)
				if len(leftovers) != 2 {
					t.Fatalf("got %d bundles, want 2", len(leftovers))
				}

				re := wantRetireError(t, run(3))
				wantFailures(t, re, http.StatusForbidden, map[v1.Hash]name.Digest{leftovers[0]: d, leftovers[1]: d})
				if got := len(referrerDigests(t, d, ctypes.CosignSignPredicateType)); got != 3 {
					t.Fatalf("got %d bundles, want 3", got)
				}
				assertFallbackIndexConsistent(t, d)

				reg.failing(nil)
				if err := run(4); err != nil {
					t.Fatal(err)
				}
				wantOneSignBundle(t, d)
				assertFallbackIndexConsistent(t, d)
			})
		}
	}
}

// TestRetireErrorNotForOtherFailures pins that a failed sign, write or
// fallback-index prune is not a *RetireError.
func TestRetireErrorNotForOtherFailures(t *testing.T) {
	oneAtATime(t)
	ctx := context.Background()
	setup := func(t *testing.T) (name.Digest, *faultyRegistry, []BundleSubject) {
		repo, reg := newFaultyTestRepo(t, false)
		d := testDigests(t, repo, "9", 1)[0]
		subjects := testSubjects(t, []name.Digest{d})
		if err := signWith(ctx, Replace, map[string]any{"run": "1"}, &fakeContentSigner{t: t}, subjects); err != nil {
			t.Fatal(err)
		}
		return d, reg, subjects
	}

	t.Run("sign", func(t *testing.T) {
		_, _, subjects := setup(t)
		err := signWith(ctx, Replace, map[string]any{"run": "2"}, &failingContentSigner{t: t}, subjects)
		wantNoRetireError(t, err)
	})

	t.Run("write", func(t *testing.T) {
		_, reg, subjects := setup(t)
		reg.failing(referrerManifestPut)
		wantNoRetireError(t, signWith(ctx, Replace, map[string]any{"run": "2"}, &fakeContentSigner{t: t}, subjects))
	})

	for _, op := range []string{"sign", "attest"} {
		t.Run("prune/"+op, func(t *testing.T) {
			repo, reg := newFaultyTestRepo(t, false)
			d := testDigests(t, repo, "8", 1)[0]
			pts := []string{"https://example.test/a", "https://example.test/b"}
			run := func(n int) error {
				if op == "sign" {
					return signWith(ctx, Replace, map[string]any{"run": float64(n)}, &fakeContentSigner{t: t}, testSubjects(t, []name.Digest{d}))
				}
				stmts := make([]*types.Statement, len(pts))
				for i, pt := range pts {
					stmts[i] = sbomStatement(t, d, pt, fmt.Sprintf(`{"run":%d}`, n))
				}
				return attestBundle(ctx, Replace, stmts, &fakeContentSigner{t: t}, nil)
			}
			if err := run(1); err != nil {
				t.Fatal(err)
			}
			// Fail every fallback-tag PUT once a delete has gone through: the
			// first is the prune after the first statement's delete.
			deleted := false
			reg.failing(func(req *http.Request) bool {
				if req.Method == http.MethodDelete {
					deleted = true
					return false
				}
				return deleted && req.Method == http.MethodPut && strings.Contains(req.URL.Path, "/manifests/sha256-")
			})
			reg.reset()
			err := run(2)
			reg.failing(nil)
			wantNoRetireError(t, err)
			if !strings.Contains(err.Error(), "pruning fallback referrers") {
				t.Errorf("error %v is not the prune failure", err)
			}
			if op == "attest" {
				// The prune failure stops the subject's later statements.
				if got := len(reg.requestsContaining("DELETE ")); got != 1 {
					t.Errorf("got %d deletes, want 1", got)
				}
				if got := bundlePayloads(t, d, pts[1]); len(got) != 1 || !bytes.Contains(got[0], []byte(`"run":1`)) {
					t.Errorf("second statement was written after a failed prune")
				}
			}
		})
	}
}
