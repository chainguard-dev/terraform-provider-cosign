// Package phase times the distinct network phases of one sign or attest
// operation, so the time an operation takes can be split between certificate
// issuance, the transparency log, timestamping and the registry.
//
// Every observation goes to a Prometheus histogram, which is left unregistered
// like secant's other collectors (see RegisterMetrics). When the context
// carries a Recorder, the observation is also added to it, which gives one
// operation's own totals. The Terraform provider uses that to log one line per
// resource.
package phase

import (
	"context"
	"io"
	"maps"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// The phases of a sign or attest operation.
const (
	// OIDCToken is fetching the ID token that Fulcio issues a certificate for.
	OIDCToken = "oidc_token"
	// Fulcio is one certificate request. Certificates are cached, so most
	// operations record none.
	Fulcio = "fulcio"
	// FulcioWait is time blocked on a certificate request that another
	// operation already has in flight for the same identity.
	FulcioWait = "fulcio_wait"
	// SCTVerify is loading the CT log keys and checking the certificate's SCT
	// on the legacy path. The first call may fetch the keys from TUF.
	SCTVerify = "sct_verify"
	// RekorRateLimitWait is time blocked on secant's own Rekor rate limiter.
	RekorRateLimitWait = "rekor_rate_limit_wait"
	// RekorV1 is one Rekor v1 upload, including its retries.
	RekorV1 = "rekor_v1"
	// RekorV2 is one Rekor v2 upload.
	RekorV2 = "rekor_v2"
	// Timestamp is one timestamp authority request.
	Timestamp = "timestamp"
	// RegistryAuth is one registry ping or token exchange.
	RegistryAuth = "registry_auth"
	// RegistryRead is one GET or HEAD against the registry API.
	RegistryRead = "registry_read"
	// RegistryWrite is one POST, PUT, PATCH or DELETE against the registry API.
	RegistryWrite = "registry_write"
)

// duration is left unregistered so only hosts that opt in via RegisterMetrics
// gather it.
var duration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
	Name:    "secant_phase_duration_seconds",
	Help:    "Seconds spent in one call of a phase of a sign or attest operation.",
	Buckets: prometheus.ExponentialBuckets(0.005, 2, 14),
}, []string{"phase"})

// RegisterMetrics registers the phase collector with r. Hosts that scrape
// metrics call this once; the Terraform provider never does.
func RegisterMetrics(r prometheus.Registerer) error {
	return r.Register(duration)
}

// Stat is what a Recorder holds for one phase.
type Stat struct {
	// Calls is how many times the phase ran.
	Calls int
	// Total is the time of those calls added together. Calls that overlap
	// each count in full, so Total can exceed the wall time of the operation.
	Total time.Duration
}

// Recorder adds up the phases of one operation. It is safe for concurrent use.
type Recorder struct {
	mu    sync.Mutex
	stats map[string]Stat
}

type recorderKey struct{}

// NewContext returns a context that carries a new Recorder, and the Recorder.
// Phases observed with the returned context, or one derived from it, are added
// to the Recorder.
func NewContext(ctx context.Context) (context.Context, *Recorder) {
	r := &Recorder{stats: map[string]Stat{}}
	return context.WithValue(ctx, recorderKey{}, r), r
}

// Stats returns a copy of the totals so far, keyed by phase. Phases that never
// ran are absent.
func (r *Recorder) Stats() map[string]Stat {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[string]Stat, len(r.stats))
	maps.Copy(out, r.stats)
	return out
}

// Fields returns the totals as log fields: <phase>_ms and <phase>_calls for
// each phase that ran.
func (r *Recorder) Fields() map[string]any {
	stats := r.Stats()
	out := make(map[string]any, 2*len(stats))
	for name, s := range stats {
		out[name+"_ms"] = s.Total.Milliseconds()
		out[name+"_calls"] = s.Calls
	}
	return out
}

// Observe records one call of a phase that took d.
func Observe(ctx context.Context, name string, d time.Duration) {
	duration.WithLabelValues(name).Observe(d.Seconds())
	r, ok := ctx.Value(recorderKey{}).(*Recorder)
	if !ok {
		return
	}
	r.mu.Lock()
	s := r.stats[name]
	s.Calls++
	s.Total += d
	r.stats[name] = s
	r.mu.Unlock()
}

// Start begins timing one call of a phase. Call the returned function when the
// call ends:
//
//	defer phase.Start(ctx, phase.Fulcio)()
func Start(ctx context.Context, name string) func() {
	start := time.Now()
	return func() { Observe(ctx, name, time.Since(start)) }
}

// Transport returns a RoundTripper that records every request sent through rt
// as one call of the phase that classify returns for it. A nil rt means
// http.DefaultTransport. A request counts from when it is sent until its
// response body is closed or fully read, and is recorded on the request's
// context.
func Transport(rt http.RoundTripper, classify func(*http.Request) string) http.RoundTripper {
	if rt == nil {
		rt = http.DefaultTransport
	}
	return &transport{inner: rt, classify: classify}
}

// FixedTransport is Transport with every request recorded as the same phase.
func FixedTransport(rt http.RoundTripper, name string) http.RoundTripper {
	return Transport(rt, func(*http.Request) string { return name })
}

// RegistryTransport is Transport for an OCI registry client. The /v2/ ping,
// requests outside the /v2/ API and token exchanges are RegistryAuth. GET and
// HEAD are RegistryRead, and everything else is RegistryWrite.
func RegistryTransport(rt http.RoundTripper) http.RoundTripper {
	return Transport(rt, classifyRegistry)
}

func classifyRegistry(req *http.Request) string {
	path := req.URL.Path
	if !strings.HasPrefix(path, "/v2/") || path == "/v2/" || isTokenEndpoint(path) {
		return RegistryAuth
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead:
		return RegistryRead
	default:
		return RegistryWrite
	}
}

// isTokenEndpoint reports whether path is a token realm that sits under /v2/,
// as on GCR and Artifact Registry (/v2/token). The registry client sends the
// token exchange through the same transport as API requests. A manifest whose
// tag is "token" or "auth" is still an API request.
func isTokenEndpoint(path string) bool {
	parts := strings.Split(strings.TrimSuffix(path, "/"), "/")
	last := parts[len(parts)-1]
	if last != "token" && last != "auth" {
		return false
	}
	return len(parts) < 2 || parts[len(parts)-2] != "manifests"
}

type transport struct {
	inner    http.RoundTripper
	classify func(*http.Request) string
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	done := Start(req.Context(), t.classify(req))
	resp, err := t.inner.RoundTrip(req)
	if err != nil || resp.Body == nil || resp.Body == http.NoBody {
		done()
		return resp, err
	}
	resp.Body = &body{ReadCloser: resp.Body, done: done}
	return resp, nil
}

// body ends a request's timing when the response has been read or closed.
type body struct {
	io.ReadCloser
	once sync.Once
	done func()
}

func (b *body) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil {
		b.once.Do(b.done)
	}
	return n, err
}

func (b *body) Close() error {
	err := b.ReadCloser.Close()
	b.once.Do(b.done)
	return err
}
