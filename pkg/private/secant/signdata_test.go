package secant

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	protorekor "github.com/sigstore/protobuf-specs/gen/pb-go/rekor/v1"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/sign"
	"github.com/sigstore/sigstore-go/pkg/testing/ca"
	"github.com/sigstore/sigstore-go/pkg/util"
	"google.golang.org/protobuf/encoding/protojson"
)

type staticOIDC string

func (staticOIDC) Enabled(context.Context) bool                      { return true }
func (s staticOIDC) Provide(context.Context, string) (string, error) { return string(s), nil }

// fakeSigstore runs stand-in Fulcio, TSA and Rekor v2 servers.
type fakeSigstore struct {
	vs                 *ca.VirtualSigstore
	fulcio, tsa, rekor *httptest.Server

	// rekorVersion is the Rekor API version the signing config gives the
	// rekor server. Zero means 2. The server only answers v2 writes.
	rekorVersion uint32
}

// newFakeSigstore starts the stand-in servers. A wrapper in wrap, keyed by
// "fulcio", "tsa" or "rekor", wraps that server's handler.
func newFakeSigstore(t *testing.T, wrap map[string]func(http.Handler) http.Handler) *fakeSigstore {
	t.Helper()
	vs, err := ca.NewVirtualSigstore()
	if err != nil {
		t.Fatal(err)
	}
	serve := func(name string, h http.HandlerFunc) *httptest.Server {
		var handler http.Handler = h
		if w, ok := wrap[name]; ok {
			handler = w(handler)
		}
		srv := httptest.NewServer(handler)
		t.Cleanup(srv.Close)
		return srv
	}
	return &fakeSigstore{
		vs: vs,
		fulcio: serve("fulcio", func(w http.ResponseWriter, _ *http.Request) {
			leaf, _, err := vs.GenerateLeafCert("signer@example.com", "https://issuer.example.com")
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"signedCertificateEmbeddedSct": map[string]any{"chain": map[string]any{"certificates": []string{certPEM}}},
			})
		}),
		tsa: serve("tsa", func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			resp, err := vs.TimestampResponse(body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_, _ = w.Write(resp)
		}),
		rekor: serve("rekor", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/v2/log/entries" {
				http.NotFound(w, r)
				return
			}
			b, _ := protojson.Marshal(&protorekor.TransparencyLogEntry{LogIndex: 1})
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write(b)
		}),
	}
}

// signer returns a BundleSigner that signs against the stand-in servers.
func (f *fakeSigstore) signer(t *testing.T, opts ...BundleSignerOption) *BundleSigner {
	t.Helper()
	start := time.Now().Add(-time.Hour)
	svc := func(url string, v uint32) []root.Service {
		return []root.Service{{URL: url, MajorAPIVersion: v, ValidityPeriodStart: start}}
	}
	anyOne := root.ServiceConfiguration{Selector: prototrustroot.ServiceSelector_ANY}
	sc, err := root.NewSigningConfig(root.SigningConfigMediaType02,
		svc(f.fulcio.URL, 1), nil,
		svc(f.rekor.URL, cmp.Or(f.rekorVersion, 2)), anyOne,
		svc(f.tsa.URL, 1), anyOne)
	if err != nil {
		t.Fatal(err)
	}

	enc := base64.RawURLEncoding.EncodeToString
	token := enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(`{"sub":"signer","iss":"https://issuer.example.com"}`)) + ".sig"
	bs, err := NewBundleSigner(staticOIDC(token), append([]BundleSignerOption{WithSigningConfig(sc), WithTrustedMaterial(f.vs)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	// With no trusted material, sign.Bundle skips verifying the stand-in
	// services' responses.
	bs.trustedMaterial = nil
	return bs
}

var testDSSEContent = &sign.DSSEData{Data: []byte(`{}`), PayloadType: "application/vnd.in-toto+json"}

// TestSignContentUsesTransportAndContext signs with a BundleSigner made with
// WithTransport against stand-in Fulcio, TSA and Rekor v2 servers, and checks
// that every request went through that transport and carried the caller's
// context.
func TestSignContentUsesTransportAndContext(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	counting := func(name string) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				hits[name]++
				mu.Unlock()
				next.ServeHTTP(w, r)
			})
		}
	}
	f := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{
		"fulcio": counting("fulcio"),
		"tsa":    counting("tsa"),
		"rekor":  counting("rekor"),
	})
	transport := &recordingTransport{}
	bs := f.signer(t, WithTransport(transport))

	ctx := context.WithValue(context.Background(), ctxKey{}, "caller")
	// The first sign gets a Fulcio certificate; the second reuses it.
	for range 2 {
		if _, err := bs.SignContent(ctx, testDSSEContent); err != nil {
			t.Fatalf("SignContent: %v", err)
		}
	}

	if want := map[string]int{"fulcio": 1, "tsa": 2, "rekor": 2}; !maps.Equal(hits, want) {
		t.Errorf("requests = %v, want %v", hits, want)
	}
	hosts := map[string]string{
		strings.TrimPrefix(f.fulcio.URL, "http://"): "fulcio",
		strings.TrimPrefix(f.tsa.URL, "http://"):    "tsa",
		strings.TrimPrefix(f.rekor.URL, "http://"):  "rekor",
	}
	seen := map[string]int{}
	for _, r := range transport.recorded() {
		name, ok := hosts[r.host]
		if !ok {
			t.Errorf("request to unexpected host %q", r.host)
			continue
		}
		seen[name]++
		if r.value != "caller" {
			t.Errorf("%s request carried context value %v, want %q", name, r.value, "caller")
		}
	}
	if !maps.Equal(seen, hits) {
		t.Errorf("requests through the transport = %v, want all of them %v", seen, hits)
	}
}

type ctxKey struct{}

type recordedRequest struct {
	host  string
	value any
}

// recordingTransport records the host of each request and the ctxKey value
// on its context, then sends it with http.DefaultTransport.
type recordingTransport struct {
	mu   sync.Mutex
	reqs []recordedRequest
}

func (rt *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.reqs = append(rt.reqs, recordedRequest{host: req.URL.Host, value: req.Context().Value(ctxKey{})})
	rt.mu.Unlock()
	return http.DefaultTransport.RoundTrip(req)
}

func (rt *recordingTransport) recorded() []recordedRequest {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return slices.Clone(rt.reqs)
}

const (
	testBypassHeader = "X-Bypass-Rate-Limit"
	testBypassToken  = "s3cret-token"
)

// headerRecorder wraps a stand-in server's handler and records the
// testBypassHeader value of each request it gets, "" when absent.
type headerRecorder struct {
	mu     sync.Mutex
	values map[string][]string
}

func (h *headerRecorder) wrap(name string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			h.mu.Lock()
			if h.values == nil {
				h.values = map[string][]string{}
			}
			h.values[name] = append(h.values[name], r.Header.Get(testBypassHeader))
			h.mu.Unlock()
			next.ServeHTTP(w, r)
		})
	}
}

func (h *headerRecorder) get(name string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.values[name])
}

// checkAbsent fails t unless each named server got requests and none of
// them carried testBypassHeader.
func (h *headerRecorder) checkAbsent(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		got := h.get(name)
		if len(got) == 0 {
			t.Errorf("no %s requests", name)
		}
		for _, v := range got {
			if v != "" {
				t.Errorf("%s request carried %s", name, testBypassHeader)
			}
		}
	}
}

// TestRekorV2Header checks that WithRekorV2Header puts its header on each
// Rekor v2 write, including the writes of a signing retry, and on no Fulcio
// or timestamp authority request, with or without WithTransport.
func TestRekorV2Header(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []BundleSignerOption
	}{
		{name: "default transport"},
		{name: "WithTransport", opts: []BundleSignerOption{WithTransport(&recordingTransport{})}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fastSignRetries(t)
			rec := &headerRecorder{}
			// The first Rekor write fails with a 502, so SignContent signs
			// again.
			rekor := &failing{n: 1, status: http.StatusBadGateway}
			f := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{
				"fulcio": rec.wrap("fulcio"),
				"tsa":    rec.wrap("tsa"),
				"rekor":  func(next http.Handler) http.Handler { return rec.wrap("rekor")(rekor.wrap(next)) },
			})
			bs := f.signer(t, append(tc.opts, WithRekorV2Header(testBypassHeader, testBypassToken))...)

			if _, err := bs.SignContent(context.Background(), testDSSEContent); err != nil {
				t.Fatalf("SignContent: %v", err)
			}
			if got, want := rec.get("rekor"), []string{testBypassToken, testBypassToken}; !slices.Equal(got, want) {
				t.Errorf("rekor %s values = %q, want %q", testBypassHeader, got, want)
			}
			rec.checkAbsent(t, "fulcio", "tsa")
		})
	}
}

// TestRekorV2HeaderAbsent checks that no request carries the header when the
// option is unset or its value is empty.
func TestRekorV2HeaderAbsent(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []BundleSignerOption
	}{
		{name: "unset"},
		{name: "empty value", opts: []BundleSignerOption{WithRekorV2Header(testBypassHeader, "")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fastSignRetries(t)
			rec := &headerRecorder{}
			f := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{
				"fulcio": rec.wrap("fulcio"),
				"tsa":    rec.wrap("tsa"),
				"rekor":  rec.wrap("rekor"),
			})
			bs := f.signer(t, tc.opts...)

			if _, err := bs.SignContent(context.Background(), testDSSEContent); err != nil {
				t.Fatalf("SignContent: %v", err)
			}
			rec.checkAbsent(t, "fulcio", "tsa", "rekor")
		})
	}
}

// TestRekorV2HeaderNotOnRekorV1 checks that a Rekor v1 write goes out
// without the header.
func TestRekorV2HeaderNotOnRekorV1(t *testing.T) {
	fastSignRetries(t)
	rec := &headerRecorder{}
	f := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{
		"tsa":   rec.wrap("tsa"),
		"rekor": rec.wrap("rekor"),
	})
	f.rekorVersion = 1
	// The Rekor v1 client checks the signature against the certificate
	// before it writes, so the certificate has to be for the signing key,
	// which the stand-in Fulcio server's isn't.
	bs := f.signer(t,
		WithCertificateProvider(newTestFulcio(t)),
		WithRekorV2Header(testBypassHeader, testBypassToken))

	// The stand-in Rekor only answers v2 writes, so the sign fails after
	// the v1 write reaches it.
	_, err := bs.SignContent(context.Background(), testDSSEContent)
	if err == nil {
		t.Fatal("SignContent succeeded against a Rekor that refuses v1 writes")
	}
	if strings.Contains(err.Error(), testBypassToken) {
		t.Errorf("SignContent error %q contains the header value", err)
	}
	rec.checkAbsent(t, "tsa", "rekor")
}

// TestHeaderTransport checks that headerTransport sets its header only on
// requests to its own scheme and host, and leaves the caller's request as
// it was.
func TestHeaderTransport(t *testing.T) {
	var got []string
	base := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		got = append(got, req.Header.Get(testBypassHeader))
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody, Request: req}, nil
	})
	rt := &headerTransport{base: base, scheme: "https", host: "rekor.example.com", field: headerField{testBypassHeader, testBypassToken}}

	for _, tc := range []struct {
		url  string
		want string
	}{
		{"https://rekor.example.com/api/v2/log/entries", testBypassToken},
		{"https://REKOR.example.com/api/v2/log/entries", testBypassToken},
		{"https://elsewhere.example.com/api/v2/log/entries", ""},
		{"https://rekor.example.com:8443/api/v2/log/entries", ""},
		{"http://rekor.example.com/api/v2/log/entries", ""},
	} {
		got = nil
		req, err := http.NewRequest(http.MethodPost, tc.url, http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := rt.RoundTrip(req); err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0] != tc.want {
			t.Errorf("%s: sent %s = %q, want %q", tc.url, testBypassHeader, got, tc.want)
		}
		if v := req.Header.Get(testBypassHeader); v != "" {
			t.Errorf("%s: caller's request modified", tc.url)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

// TestTSAHeader checks that WithTSAHeader puts its header on each timestamp
// authority request, including the TSA client's own retry and the request of
// a signing retry, and on no Fulcio or Rekor request, with or without
// WithTransport.
func TestTSAHeader(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []BundleSignerOption
	}{
		{name: "default transport"},
		{name: "WithTransport", opts: []BundleSignerOption{WithTransport(&recordingTransport{})}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fastSignRetries(t)
			rec := &headerRecorder{}
			// The first timestamp request fails with a 502, so the TSA
			// client retries it. Its retries wait at least a second, so
			// this test forces only one.
			tsa := &failing{n: 1, status: http.StatusBadGateway}
			// The first Rekor write fails with a 502, so SignContent signs
			// again and asks the TSA for a new timestamp.
			rekor := &failing{n: 1, status: http.StatusBadGateway}
			f := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{
				"fulcio": rec.wrap("fulcio"),
				"tsa":    func(next http.Handler) http.Handler { return rec.wrap("tsa")(tsa.wrap(next)) },
				"rekor":  func(next http.Handler) http.Handler { return rec.wrap("rekor")(rekor.wrap(next)) },
			})
			bs := f.signer(t, append(tc.opts, WithTSAHeader(testBypassHeader, testBypassToken))...)

			if _, err := bs.SignContent(context.Background(), testDSSEContent); err != nil {
				t.Fatalf("SignContent: %v", err)
			}
			if got, want := rec.get("tsa"), []string{testBypassToken, testBypassToken, testBypassToken}; !slices.Equal(got, want) {
				t.Errorf("tsa %s values = %q, want %q", testBypassHeader, got, want)
			}
			rec.checkAbsent(t, "fulcio", "rekor")
		})
	}
}

// TestTSAHeaderAbsent checks that no request carries the header when the
// option is unset or its value is empty.
func TestTSAHeaderAbsent(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []BundleSignerOption
	}{
		{name: "unset"},
		{name: "empty value", opts: []BundleSignerOption{WithTSAHeader(testBypassHeader, "")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fastSignRetries(t)
			rec := &headerRecorder{}
			f := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{
				"fulcio": rec.wrap("fulcio"),
				"tsa":    rec.wrap("tsa"),
				"rekor":  rec.wrap("rekor"),
			})
			bs := f.signer(t, tc.opts...)

			if _, err := bs.SignContent(context.Background(), testDSSEContent); err != nil {
				t.Fatalf("SignContent: %v", err)
			}
			rec.checkAbsent(t, "fulcio", "tsa", "rekor")
		})
	}
}

// TestTSAAndRekorV2Headers checks that with both options set, each service
// gets only its own header value, and Fulcio gets neither.
func TestTSAAndRekorV2Headers(t *testing.T) {
	const tsaToken = "tsa-token"
	fastSignRetries(t)
	rec := &headerRecorder{}
	f := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{
		"fulcio": rec.wrap("fulcio"),
		"tsa":    rec.wrap("tsa"),
		"rekor":  rec.wrap("rekor"),
	})
	bs := f.signer(t,
		WithTSAHeader(testBypassHeader, tsaToken),
		WithRekorV2Header(testBypassHeader, testBypassToken))

	if _, err := bs.SignContent(context.Background(), testDSSEContent); err != nil {
		t.Fatalf("SignContent: %v", err)
	}
	if got, want := rec.get("tsa"), []string{tsaToken}; !slices.Equal(got, want) {
		t.Errorf("tsa %s values = %q, want %q", testBypassHeader, got, want)
	}
	if got, want := rec.get("rekor"), []string{testBypassToken}; !slices.Equal(got, want) {
		t.Errorf("rekor %s values = %q, want %q", testBypassHeader, got, want)
	}
	rec.checkAbsent(t, "fulcio")
}

// uaRecorder wraps a stand-in server's handler and records the User-Agent
// of each request it gets.
type uaRecorder struct {
	mu     sync.Mutex
	values map[string][]string
}

func (u *uaRecorder) wrap(name string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u.mu.Lock()
			if u.values == nil {
				u.values = map[string][]string{}
			}
			u.values[name] = append(u.values[name], r.UserAgent())
			u.mu.Unlock()
			next.ServeHTTP(w, r)
		})
	}
}

// check fails t unless each named server got requests and all of them
// carried User-Agent want.
func (u *uaRecorder) check(t *testing.T, want string, names ...string) {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, name := range names {
		got := u.values[name]
		if len(got) == 0 {
			t.Errorf("no %s requests", name)
		}
		for _, v := range got {
			if v != want {
				t.Errorf("%s User-Agent = %q, want %q", name, v, want)
			}
		}
	}
}

// TestUserAgent checks that WithUserAgent prefixes sigstore-go's User-Agent
// on each Fulcio, timestamp authority and Rekor v2 request, for the Fulcio
// client NewBundleSigner makes from a fixed signing config and the one a
// signing config loader's source makes, with or without WithTransport, and
// that requests carry sigstore-go's own User-Agent when the option is unset
// or empty.
func TestUserAgent(t *testing.T) {
	const ua = "test-service"
	sdk := util.ConstructUserAgent()
	for _, tc := range []struct {
		name string
		opts []BundleSignerOption
		want string
	}{
		{name: "default transport", opts: []BundleSignerOption{WithUserAgent(ua)}, want: ua + " " + sdk},
		{name: "WithTransport", opts: []BundleSignerOption{WithUserAgent(ua), WithTransport(&recordingTransport{})}, want: ua + " " + sdk},
		{name: "unset", want: sdk},
		{name: "empty", opts: []BundleSignerOption{WithUserAgent("")}, want: sdk},
	} {
		for _, loader := range []bool{false, true} {
			name := tc.name
			if loader {
				name += "/loader"
			}
			t.Run(name, func(t *testing.T) {
				rec := &uaRecorder{}
				f := newFakeSigstore(t, map[string]func(http.Handler) http.Handler{
					"fulcio": rec.wrap("fulcio"),
					"tsa":    rec.wrap("tsa"),
					"rekor":  rec.wrap("rekor"),
				})
				var bs *BundleSigner
				if loader {
					sc := testSigningConfig(t, f.fulcio.URL, f.rekor.URL, f.tsa.URL, time.Now().Add(-time.Hour), time.Time{})
					load := func(context.Context) (*root.SigningConfig, error) { return sc, nil }
					bs = loaderSignerWith(t, f, append([]BundleSignerOption{WithSigningConfigLoader(load, time.Hour)}, tc.opts...)...)
				} else {
					bs = f.signer(t, tc.opts...)
				}

				if _, err := bs.SignContent(context.Background(), testDSSEContent); err != nil {
					t.Fatalf("SignContent: %v", err)
				}
				rec.check(t, tc.want, "fulcio", "tsa", "rekor")
			})
		}
	}
}

// loaderSignerWith returns a BundleSigner made with opts that signs against
// f's servers. opts must supply the signing config.
func loaderSignerWith(t *testing.T, f *fakeSigstore, opts ...BundleSignerOption) *BundleSigner {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	token := enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(`{"sub":"signer","iss":"https://issuer.example.com"}`)) + ".sig"
	bs, err := NewBundleSigner(staticOIDC(token), append([]BundleSignerOption{WithTrustedMaterial(f.vs)}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	// With no trusted material, sign.Bundle skips verifying the stand-in
	// services' responses.
	bs.trustedMaterial = nil
	return bs
}
