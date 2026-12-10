package secant

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/types"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// TestConcurrentSkipSameWritersConverge pins what two concurrent SKIPSAME
// attest writers with different payloads do to a subject that already carries
// a bundle X of their predicate type, when both list the subject's referrers
// before either writes. Nothing orders them: both supersede X, so X is gone
// and, where the registry keeps both writes listed, both new bundles remain.
// The next SKIPSAME run for one of the payloads converges on that payload
// alone.
//
// The interleaving is forced: each writer's referrer manifest PUT is held
// until both writers' referrers listings have been served, and without the
// native Referrers API each writer's delete of X is held until both have
// written the fallback index.
func TestConcurrentSkipSameWritersConverge(t *testing.T) {
	ctx := context.Background()

	for _, referrersSupport := range []bool{true, false} {
		topology := "fallback tag index"
		if referrersSupport {
			topology = "native referrers api"
		}
		t.Run(topology, func(t *testing.T) {
			repo, reg := newFaultyTestRepo(t, referrersSupport)
			d := testDigests(t, repo, "b", 1)[0]

			statement := func(body string) *types.Statement {
				stmt, err := NewStatement(d, strings.NewReader(body), testSBOMType)
				if err != nil {
					t.Fatal(err)
				}
				withSubjectDescriptors(t, []*types.Statement{stmt})
				return stmt
			}
			x, y1, y2 := statement(`{"sbom":"x"}`), statement(`{"sbom":"y1"}`), statement(`{"sbom":"y2"}`)

			if err := attestBundle(ctx, SkipSame, []*types.Statement{x}, &fakeContentSigner{t: t}, nil); err != nil {
				t.Fatalf("seeding X: %v", err)
			}
			wantPayloads(t, d, testSBOMType, x.Payload)
			xRefs, err := matchingBundleReferrers(d, testSBOMType, nil)
			if err != nil || len(xRefs) != 1 {
				t.Fatalf("got %d referrers (%v), want X alone", len(xRefs), err)
			}
			xDigest := d.Digest(xRefs[0].Digest.String())

			// Each writer tags its requests with its own user agent, so the
			// gate can tell whose listing was served.
			writers := []string{"writer-y1", "writer-y2"}
			writerOf := func(req *http.Request) string {
				for _, w := range writers {
					if strings.Contains(req.UserAgent(), w) {
						return w
					}
				}
				return ""
			}
			// A listing is the native Referrers API call, or without it the
			// read of the sha256-<subject> fallback tag. A writer reads the
			// fallback tag again only after its manifest PUT, which the gate
			// holds, so the first such read is its listing.
			listing := func(req *http.Request) bool {
				if req.Method != http.MethodGet {
					return false
				}
				if referrersSupport {
					return strings.Contains(req.URL.Path, "/referrers/")
				}
				return strings.Contains(req.URL.Path, "/manifests/sha256-")
			}
			// Without the native Referrers API each write then re-PUTs the
			// fallback index, listing X from that writer's stale read. The
			// registry rejects an index naming a deleted manifest, so X's
			// delete is held until both writers' index PUTs have been served.
			// A writer PUTs the fallback tag again only to prune, after its
			// delete, so the first such PUT is its write's.
			indexPut := func(req *http.Request) bool {
				return !referrersSupport && req.Method == http.MethodPut && strings.Contains(req.URL.Path, "/manifests/sha256-")
			}

			listed, indexed := newWriterBarrier(writers), newWriterBarrier(writers)
			if referrersSupport {
				indexed.release()
			}
			var (
				mu       sync.Mutex
				timedOut []string
			)
			hold := func(b *writerBarrier, what string) {
				select {
				case <-b.done:
				case <-time.After(30 * time.Second):
					mu.Lock()
					timedOut = append(timedOut, what)
					mu.Unlock()
				}
			}
			reg.hooking(
				func(req *http.Request) {
					if writerOf(req) == "" {
						return
					}
					switch {
					case referrerManifestPut(req):
						hold(listed, "listings")
					case manifestDelete(req):
						hold(indexed, "fallback index writes")
					}
				},
				func(req *http.Request) {
					w := writerOf(req)
					switch {
					case w == "":
					case listing(req):
						listed.arrive(w)
					case indexPut(req):
						indexed.arrive(w)
					}
				},
			)

			var wg sync.WaitGroup
			errs := make([]error, len(writers))
			for i, stmt := range []*types.Statement{y1, y2} {
				wg.Go(func() {
					ropt := []remote.Option{remote.WithUserAgent(writers[i])}
					errs[i] = attestBundle(ctx, SkipSame, []*types.Statement{stmt}, &fakeContentSigner{t: t}, ropt)
				})
			}
			wg.Wait()
			reg.hooking(nil, nil)

			mu.Lock()
			if len(timedOut) != 0 {
				t.Fatalf("the gate timed out waiting for both writers' %v", timedOut)
			}
			mu.Unlock()
			for _, b := range []*writerBarrier{listed, indexed} {
				select {
				case <-b.done:
				default:
					t.Fatal("the writers did not both list and write before either deleted X")
				}
			}
			for i, err := range errs {
				if err != nil {
					t.Fatalf("%s: %v", writers[i], err)
				}
			}

			// Both writers superseded X.
			if _, err := remote.Head(xDigest); err == nil {
				t.Errorf("X (%s) is still in the registry", xDigest.DigestStr())
			}
			got := bundlePayloads(t, d, testSBOMType)
			for _, p := range got {
				if bytes.Equal(p, x.Payload) {
					t.Errorf("X is still listed")
				}
			}
			// With the native Referrers API both writes stay listed. Without
			// it each write rewrites the one fallback index unconditionally,
			// so either may have dropped the other's entry.
			if referrersSupport {
				wantPayloads(t, d, testSBOMType, y1.Payload, y2.Payload)
			}
			y1Listed := false
			for _, p := range got {
				if bytes.Equal(p, y1.Payload) {
					y1Listed = true
				}
			}

			// The converging run keeps Y1, without signing it again when it
			// is still listed, and supersedes Y2.
			signer := &fakeContentSigner{t: t}
			if err := attestBundle(ctx, SkipSame, []*types.Statement{y1}, signer, nil); err != nil {
				t.Fatalf("converging run: %v", err)
			}
			wantPayloads(t, d, testSBOMType, y1.Payload)
			assertFallbackIndexConsistent(t, d)
			wantCalls := 1
			if y1Listed {
				wantCalls = 0
			}
			if signer.calls != wantCalls {
				t.Errorf("converging run signed %d times, want %d (Y1 listed: %v)", signer.calls, wantCalls, y1Listed)
			}
		})
	}
}

// writerBarrier is released once every writer has arrived.
type writerBarrier struct {
	mu      sync.Mutex
	waiting map[string]bool
	done    chan struct{}
}

func newWriterBarrier(writers []string) *writerBarrier {
	b := &writerBarrier{waiting: map[string]bool{}, done: make(chan struct{})}
	for _, w := range writers {
		b.waiting[w] = true
	}
	return b
}

// arrive records w. Arriving again, or after the release, does nothing.
func (b *writerBarrier) arrive(w string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.waiting[w] {
		return
	}
	delete(b.waiting, w)
	if len(b.waiting) == 0 {
		close(b.done)
	}
}

// release lets everyone through without waiting for the writers.
func (b *writerBarrier) release() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.waiting) != 0 {
		b.waiting = nil
		close(b.done)
	}
}
