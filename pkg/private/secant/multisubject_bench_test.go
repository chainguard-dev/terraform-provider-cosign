package secant

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"text/tabwriter"
	"time"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/types"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"golang.org/x/sync/errgroup"
	"golang.org/x/time/rate"
	"google.golang.org/protobuf/encoding/protojson"
)

// This file compares signing and attesting an image index and its per-platform
// manifests one digest at a time against doing it with multi-subject
// statements (SignBundleDigests and NewMultiSubjectStatements). Fulcio, the
// timestamp authority, Rekor and the registry are fakes that sleep for a
// configurable time per call, so the result shows the calls saved and the wall
// time that follows from them. The latencies are assumptions, not
// measurements; set them from real numbers with the environment variables
// below. SECANT_BENCH_FULCIO, SECANT_BENCH_TSA, SECANT_BENCH_REKOR and
// SECANT_BENCH_REGISTRY take a duration. SECANT_BENCH_REKOR_QPS sets the rate
// of the Rekor rate limiter, and 0 turns the limiter off.
//
// Run the benchmarks:
//
//	go test ./pkg/private/secant/ -run '^$' -bench MultiSubject -benchtime 1x
//
// Or print one table:
//
//	SECANT_BENCH_TABLE=1 go test ./pkg/private/secant/ -run TestMultiSubjectSavingsTable -v

// benchLatency is how long each fake service takes per call.
type benchLatency struct {
	// fulcio is paid once per run: the certificate is cached afterwards.
	fulcio time.Duration
	// tsa and rekor are paid once per signature, one after the other, as
	// sign.Bundle does.
	tsa, rekor time.Duration
	// registry is paid once per registry request.
	registry time.Duration
	// rekorQPS and rekorBurst are the Rekor rate limiter that every signature
	// waits on, starting from a full bucket. A rekorQPS of 0 means no limiter.
	rekorQPS   float64
	rekorBurst int
}

func benchLatencyFromEnv(tb testing.TB) benchLatency {
	tb.Helper()
	get := func(key string, def time.Duration) time.Duration {
		v := os.Getenv(key)
		if v == "" {
			return def
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			tb.Fatalf("%s=%q: %v", key, v, err)
		}
		return d
	}
	// The limiter defaults to what tlog.RekorRateLimiter uses.
	qps, burst := 5.0, 50
	if v := os.Getenv("SECANT_BENCH_REKOR_QPS"); v != "" {
		if _, err := fmt.Sscanf(v, "%g", &qps); err != nil {
			tb.Fatalf("SECANT_BENCH_REKOR_QPS=%q: %v", v, err)
		}
	}
	return benchLatency{
		rekorQPS:   qps,
		rekorBurst: burst,
		fulcio:     get("SECANT_BENCH_FULCIO", 300*time.Millisecond),
		tsa:        get("SECANT_BENCH_TSA", 100*time.Millisecond),
		rekor:      get("SECANT_BENCH_REKOR", 400*time.Millisecond),
		registry:   get("SECANT_BENCH_REGISTRY", 40*time.Millisecond),
	}
}

// benchSigner stands in for BundleSigner. Each SignContent waits on the Rekor
// rate limiter, then is one timestamp and one Rekor entry; only the first also
// waits for a Fulcio certificate.
type benchSigner struct {
	lat     benchLatency
	limiter *rate.Limiter // nil for none

	cert                   sync.Once
	fulcio, tsa, rekorLogs atomic.Int64
}

func (s *benchSigner) SignContent(ctx context.Context, content sign.Content) ([]byte, error) {
	data, ok := content.(*sign.DSSEData)
	if !ok {
		return nil, fmt.Errorf("got content type %T, want *sign.DSSEData", content)
	}
	if s.limiter != nil {
		if err := s.limiter.Wait(ctx); err != nil {
			return nil, err
		}
	}
	// Concurrent signers wait for one certificate, as CachingCertProvider
	// makes them.
	s.cert.Do(func() {
		s.fulcio.Add(1)
		time.Sleep(s.lat.fulcio)
	})
	s.tsa.Add(1)
	time.Sleep(s.lat.tsa)
	s.rekorLogs.Add(1)
	time.Sleep(s.lat.rekor)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return protojson.Marshal(&protobundle.Bundle{
		MediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
		Content: &protobundle.Bundle_DsseEnvelope{
			DsseEnvelope: &dsse.Envelope{
				Payload:     data.Data,
				PayloadType: "application/vnd.in-toto+json",
			},
		},
	})
}

// benchRegistry is an in-memory registry with the Referrers API that sleeps
// before each request and counts reads and writes. The /v2/ ping is not
// counted.
type benchRegistry struct {
	host          string
	reads, writes atomic.Int64
}

func newBenchRegistry(tb testing.TB, latency time.Duration) *benchRegistry {
	tb.Helper()
	r := &benchRegistry{}
	reg := registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0)))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/v2/" {
			time.Sleep(latency)
			switch req.Method {
			case http.MethodGet, http.MethodHead:
				r.reads.Add(1)
			default:
				r.writes.Add(1)
			}
		}
		reg.ServeHTTP(w, req)
	}))
	tb.Cleanup(srv.Close)
	r.host = strings.TrimPrefix(srv.URL, "http://")
	return r
}

// benchScenario is the shape of what gets signed: indexes image indexes, each
// with platforms per-platform manifests, and one attestation per predicate on
// every digest.
type benchScenario struct {
	name      string
	indexes   int
	platforms int
}

// benchPredicates are the three predicates a release attests on every digest:
// SBOM, image configuration and provenance.
var benchPredicates = []string{"spdxjson", "https://apko.dev/image-configuration", "https://slsa.dev/provenance/v1"}

// benchParallelism is how many sign or attest operations run at once, like
// Terraform's default of 10 concurrent resource operations.
const benchParallelism = 10

type benchMode int

const (
	// perDigest is one statement per digest: a sign per digest, and one
	// AttestBundle call per digest with a statement per predicate. This is
	// what cosign_sign and cosign_attest do today.
	perDigest benchMode = iota
	// sharedProvenance signs with one multi-subject statement and shares only
	// the provenance between an index and its manifests. The SBOM and the
	// image configuration stay per digest.
	sharedProvenance
	// sharedAll signs with one multi-subject statement and shares every
	// predicate between an index and its manifests.
	sharedAll
)

func (m benchMode) String() string {
	return [...]string{"per-digest", "shared-sign+provenance", "shared-all"}[m]
}

type benchResult struct {
	fulcio, signatures, reads, writes int64
	wall                              time.Duration
}

var benchRun atomic.Int64

// runBenchScenario signs and attests one scenario against fresh subjects and
// returns the calls it made and the time it took.
func runBenchScenario(tb testing.TB, sc benchScenario, mode benchMode, lat benchLatency) benchResult {
	tb.Helper()
	ctx := context.Background()
	reg := newBenchRegistry(tb, lat.registry)
	signer := &benchSigner{lat: lat}
	if lat.rekorQPS > 0 {
		signer.limiter = rate.NewLimiter(rate.Limit(lat.rekorQPS), lat.rekorBurst)
	}
	ropt := []remote.Option{remote.WithContext(ctx)}
	ociOpts := []ociremote.Option{ociremote.WithRemoteOptions(ropt...)}

	run := benchRun.Add(1)
	repo, err := name.NewRepository(fmt.Sprintf("%s/bench-%d", reg.host, run))
	if err != nil {
		tb.Fatal(err)
	}

	// Build every operation up front so only the service calls are timed.
	var ops []func() error
	for i := range sc.indexes {
		// The index first, then its per-platform manifests. None is pushed:
		// signing by digest never reads the subject.
		digests := make([]name.Digest, 0, sc.platforms+1)
		for p := range sc.platforms + 1 {
			sum := sha256.Sum256(fmt.Appendf(nil, "run %d index %d member %d", run, i, p))
			digests = append(digests, repo.Digest(fmt.Sprintf("sha256:%x", sum)))
		}

		perDigestStatement := func(d name.Digest, ptype string) *types.Statement {
			stmt, err := NewStatement(d, strings.NewReader(fmt.Sprintf(`{"for":%q}`, d.DigestStr())), ptype)
			if err != nil {
				tb.Fatal(err)
			}
			return stmt
		}
		sharedStatements := func(ptype string) []*types.Statement {
			stmts, err := NewMultiSubjectStatements(digests, strings.NewReader(fmt.Sprintf(`{"for":%q}`, digests[0].DigestStr())), ptype)
			if err != nil {
				tb.Fatal(err)
			}
			return stmts
		}
		attestOp := func(statements []*types.Statement) func() error {
			for _, stmt := range statements {
				h, err := v1.NewHash(stmt.Digest.DigestStr())
				if err != nil {
					tb.Fatal(err)
				}
				stmt.SubjectDescriptor = &v1.Descriptor{Digest: h}
			}
			return func() error { return attestBundle(ctx, SkipSame, statements, signer, ropt) }
		}

		switch mode {
		case perDigest:
			// One sign operation walks the index and its manifests in turn.
			ops = append(ops, func() error {
				for _, d := range digests {
					if err := signBundleDigest(ctx, SkipSame, nil, signer, d, nil, ropt, ociOpts); err != nil {
						return err
					}
				}
				return nil
			})
			// One attest operation per digest.
			for _, d := range digests {
				var statements []*types.Statement
				for _, ptype := range benchPredicates {
					statements = append(statements, perDigestStatement(d, ptype))
				}
				ops = append(ops, attestOp(statements))
			}
		case sharedProvenance, sharedAll:
			subjects := make([]signSubject, 0, len(digests))
			for _, d := range digests {
				subjects = append(subjects, signSubject{digest: d})
			}
			ops = append(ops, func() error {
				return signBundleStatement(ctx, SkipSame, nil, signer, subjects, ropt, ociOpts)
			})
			// One attest operation for the index and its manifests together.
			var statements []*types.Statement
			for i, ptype := range benchPredicates {
				if mode == sharedAll || i == len(benchPredicates)-1 {
					statements = append(statements, sharedStatements(ptype)...)
					continue
				}
				for _, d := range digests {
					statements = append(statements, perDigestStatement(d, ptype))
				}
			}
			ops = append(ops, attestOp(statements))
		}
	}

	start := time.Now()
	g := errgroup.Group{}
	g.SetLimit(benchParallelism)
	for _, op := range ops {
		g.Go(op)
	}
	if err := g.Wait(); err != nil {
		tb.Fatalf("%s, %s: %v", sc.name, mode, err)
	}
	return benchResult{
		fulcio:     signer.fulcio.Load(),
		signatures: signer.rekorLogs.Load(),
		reads:      reg.reads.Load(),
		writes:     reg.writes.Load(),
		wall:       time.Since(start),
	}
}

var benchScenarios = []benchScenario{
	{name: "1 index + 2 manifests", indexes: 1, platforms: 2},
	{name: "1 index + 8 manifests", indexes: 1, platforms: 8},
	// The measured release build: about 10 cosign_sign and 30 cosign_attest
	// operations, which is 10 indexes of two platforms each.
	{name: "build: 10 indexes x 2 manifests", indexes: 10, platforms: 2},
	{name: "build: 10 indexes x 8 manifests", indexes: 10, platforms: 8},
}

var benchModes = []benchMode{perDigest, sharedProvenance, sharedAll}

func BenchmarkMultiSubject(b *testing.B) {
	lat := benchLatencyFromEnv(b)
	for _, sc := range benchScenarios {
		for _, mode := range benchModes {
			b.Run(strings.ReplaceAll(sc.name, " ", "_")+"/"+mode.String(), func(b *testing.B) {
				var total benchResult
				for b.Loop() {
					r := runBenchScenario(b, sc, mode, lat)
					total.signatures += r.signatures
					total.reads += r.reads
					total.writes += r.writes
				}
				n := float64(b.N)
				b.ReportMetric(float64(total.signatures)/n, "rekor-entries/op")
				b.ReportMetric(float64(total.reads)/n, "registry-reads/op")
				b.ReportMetric(float64(total.writes)/n, "registry-writes/op")
			})
		}
	}
}

// TestMultiSubjectSavingsTable prints the comparison as one table. It sleeps
// for real, so it only runs when SECANT_BENCH_TABLE is set.
func TestMultiSubjectSavingsTable(t *testing.T) {
	if os.Getenv("SECANT_BENCH_TABLE") == "" {
		t.Skip("set SECANT_BENCH_TABLE=1 to run")
	}
	lat := benchLatencyFromEnv(t)

	var out strings.Builder
	limiter := "no rekor rate limiter"
	if lat.rekorQPS > 0 {
		limiter = fmt.Sprintf("rekor rate limiter %g/s with burst %d", lat.rekorQPS, lat.rekorBurst)
	}
	fmt.Fprintf(&out, "\nlatency per call: fulcio %v (once), tsa %v, rekor %v, registry %v; %s; %d operations at once; %d predicates per digest; SKIPSAME on fresh subjects\n\n",
		lat.fulcio, lat.tsa, lat.rekor, lat.registry, limiter, benchParallelism, len(benchPredicates))
	w := tabwriter.NewWriter(&out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "scenario\tmode\tfulcio\ttsa+rekor\tsaved\treg reads\treg writes\twall\tsaved")
	for _, sc := range benchScenarios {
		var base benchResult
		for _, mode := range benchModes {
			r := runBenchScenario(t, sc, mode, lat)
			if mode == perDigest {
				base = r
			}
			fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d (%.0f%%)\t%d\t%d\t%.2fs\t%.2fs (%.0f%%)\n",
				sc.name, mode, r.fulcio, r.signatures,
				base.signatures-r.signatures, 100*float64(base.signatures-r.signatures)/float64(base.signatures),
				r.reads, r.writes,
				r.wall.Seconds(), (base.wall - r.wall).Seconds(), 100*float64(base.wall-r.wall)/float64(base.wall))
		}
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	t.Log(out.String())
}
