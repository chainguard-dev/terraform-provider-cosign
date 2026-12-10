package phase

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func TestRecorderAddsUpPhases(t *testing.T) {
	ctx, rec := NewContext(context.Background())
	// A derived context records to the same Recorder.
	child, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { Observe(child, RekorV1, 20*time.Millisecond) })
	}
	wg.Wait()
	Observe(ctx, Fulcio, 300*time.Millisecond)

	stats := rec.Stats()
	if got, want := stats[RekorV1], (Stat{Calls: 10, Total: 200 * time.Millisecond}); got != want {
		t.Errorf("rekor_v1 = %+v, want %+v", got, want)
	}
	if got, want := stats[Fulcio], (Stat{Calls: 1, Total: 300 * time.Millisecond}); got != want {
		t.Errorf("fulcio = %+v, want %+v", got, want)
	}
	if _, ok := stats[Timestamp]; ok {
		t.Errorf("timestamp never ran but is in %v", stats)
	}

	fields := rec.Fields()
	want := map[string]any{
		"rekor_v1_ms": int64(200), "rekor_v1_calls": 10,
		"fulcio_ms": int64(300), "fulcio_calls": 1,
	}
	if len(fields) != len(want) {
		t.Errorf("fields = %v, want %v", fields, want)
	}
	for k, v := range want {
		if fields[k] != v {
			t.Errorf("fields[%q] = %v, want %v", k, fields[k], v)
		}
	}
}

func TestObserveWithoutRecorder(t *testing.T) {
	// Must not panic: most callers of secant never attach a Recorder.
	Observe(context.Background(), Fulcio, time.Millisecond)
	Start(context.Background(), RekorV2)(nil)
}

func TestStartMeasuresElapsedTime(t *testing.T) {
	ctx, rec := NewContext(context.Background())
	done := Start(ctx, Timestamp)
	time.Sleep(15 * time.Millisecond)
	done(nil)
	got := rec.Stats()[Timestamp]
	if got.Calls != 1 || got.Total < 15*time.Millisecond {
		t.Errorf("timestamp = %+v, want 1 call of at least 15ms", got)
	}
}

func TestRegisterMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	if err := RegisterMetrics(reg); err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}
	before := sampleCount(t, reg, SCTVerify)
	Observe(context.Background(), SCTVerify, time.Millisecond)
	if got := sampleCount(t, reg, SCTVerify); got != before+1 {
		t.Errorf("sct_verify sample count = %d, want %d", got, before+1)
	}
}

func sampleCount(t *testing.T, g prometheus.Gatherer, name string) uint64 {
	t.Helper()
	families, err := g.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() != "secant_phase_duration_seconds" {
			continue
		}
		for _, m := range f.GetMetric() {
			if labelValue(m, "phase") == name {
				return m.GetHistogram().GetSampleCount()
			}
		}
	}
	return 0
}

func labelValue(m *dto.Metric, name string) string {
	for _, l := range m.GetLabel() {
		if l.GetName() == name {
			return l.GetValue()
		}
	}
	return ""
}

func TestRegistryTransportClassifiesRequests(t *testing.T) {
	const delay = 20 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(delay)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	ctx, rec := NewContext(context.Background())
	client := &http.Client{Transport: RegistryTransport(nil)}
	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/v2/"},
		{http.MethodGet, "/token"},
		// GCR and Artifact Registry keep their token realm under /v2/.
		{http.MethodGet, "/v2/token"},
		{http.MethodPost, "/v2/token"},
		{http.MethodGet, "/v2/auth"},
		// A tag named like a token endpoint is still a manifest read.
		{http.MethodGet, "/v2/repo/manifests/token"},
		{http.MethodGet, "/v2/repo/manifests/latest"},
		{http.MethodHead, "/v2/repo/blobs/sha256:abc"},
		{http.MethodGet, "/v2/repo/referrers/sha256:abc"},
		{http.MethodPost, "/v2/repo/blobs/uploads/"},
		{http.MethodPut, "/v2/repo/manifests/latest"},
		{http.MethodDelete, "/v2/repo/manifests/sha256:abc"},
	} {
		req, err := http.NewRequestWithContext(ctx, r.method, srv.URL+r.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, resp.Body); err != nil {
			t.Fatal(err)
		}
		// Reading to the end and closing must count the request once.
		resp.Body.Close()
	}

	stats := rec.Stats()
	for name, calls := range map[string]int{RegistryAuth: 5, RegistryRead: 4, RegistryWrite: 3} {
		got := stats[name]
		if got.Calls != calls {
			t.Errorf("%s calls = %d, want %d", name, got.Calls, calls)
		}
		if atLeast := time.Duration(calls) * delay; got.Total < atLeast {
			t.Errorf("%s total = %v, want at least %v", name, got.Total, atLeast)
		}
	}
	if len(stats) != 3 {
		t.Errorf("stats = %v, want only the three registry phases", stats)
	}
}

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, io.ErrUnexpectedEOF
}

func TestTransportRecordsFailedRequests(t *testing.T) {
	ctx, rec := NewContext(context.Background())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://tsa.invalid/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FixedTransport(failingTransport{}, Timestamp).RoundTrip(req); err == nil {
		t.Fatal("RoundTrip succeeded, want an error")
	}
	if got := rec.Stats()[Timestamp].Calls; got != 1 {
		t.Errorf("timestamp calls = %d, want 1", got)
	}
}
