package phase

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// recordSpans installs an SDK tracer provider that keeps every span in memory
// for the rest of the test, and returns a context under a root span from it.
func recordSpans(t *testing.T) (context.Context, trace.Span, *tracetest.SpanRecorder) {
	t.Helper()
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		_ = tp.Shutdown(context.Background())
	})
	ctx, root := tp.Tracer("test").Start(context.Background(), "root")
	return ctx, root, sr
}

func spanNamed(t *testing.T, sr *tracetest.SpanRecorder, name string) sdktrace.ReadOnlySpan {
	t.Helper()
	var found sdktrace.ReadOnlySpan
	for _, s := range sr.Ended() {
		if s.Name() != name {
			continue
		}
		if found != nil {
			t.Fatalf("more than one %s span", name)
		}
		found = s
	}
	if found == nil {
		t.Fatalf("no %s span among %d", name, len(sr.Ended()))
	}
	return found
}

func TestStartEmitsSpanUnderCaller(t *testing.T) {
	ctx, root, sr := recordSpans(t)

	done := Start(ctx, FulcioWait)
	time.Sleep(10 * time.Millisecond)
	done(nil)

	s := spanNamed(t, sr, "secant.fulcio_wait")
	if got, want := s.Parent().SpanID(), root.SpanContext().SpanID(); got != want {
		t.Errorf("parent = %v, want the caller's span %v", got, want)
	}
	if got := s.InstrumentationScope().Name; got != TracerName {
		t.Errorf("tracer = %q, want %q", got, TracerName)
	}
	var phaseAttr string
	for _, kv := range s.Attributes() {
		if kv.Key == AttributeKey {
			phaseAttr = kv.Value.AsString()
		}
	}
	if phaseAttr != FulcioWait {
		t.Errorf("%s = %q, want %q", AttributeKey, phaseAttr, FulcioWait)
	}
	if d := s.EndTime().Sub(s.StartTime()); d < 10*time.Millisecond {
		t.Errorf("span lasted %v, want at least 10ms", d)
	}
}

func TestStartSpanNestsWork(t *testing.T) {
	ctx, _, sr := recordSpans(t)
	ctx, rec := NewContext(ctx)

	phaseCtx, done := StartSpan(ctx, OIDCToken)
	_, child := otel.Tracer("test").Start(phaseCtx, "token exchange")
	child.End()
	done(nil)

	parent := spanNamed(t, sr, "secant.oidc_token")
	if got, want := spanNamed(t, sr, "token exchange").Parent().SpanID(), parent.SpanContext().SpanID(); got != want {
		t.Errorf("work started from the phase context has parent %v, want the phase span %v", got, want)
	}
	// The returned context still carries the caller's Recorder.
	if got := rec.Stats()[OIDCToken].Calls; got != 1 {
		t.Errorf("oidc_token calls = %d, want 1", got)
	}
}

// TestDoneSetsErrorStatus pins that a phase ended with an error records it on
// its span and sets the span's status to Error, and that one ended with nil
// leaves the status unset.
func TestDoneSetsErrorStatus(t *testing.T) {
	failure := errors.New("fulcio said no")
	for _, tc := range []struct {
		name  string
		start func(context.Context, string) func(error)
	}{
		{"Start", Start},
		{"StartSpan", func(ctx context.Context, name string) func(error) {
			_, done := StartSpan(ctx, name)
			return done
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, _, sr := recordSpans(t)
			ctx, rec := NewContext(ctx)

			tc.start(ctx, Fulcio)(failure)
			tc.start(ctx, OIDCToken)(nil)

			failed := spanNamed(t, sr, "secant.fulcio")
			if got := failed.Status(); got.Code != codes.Error || got.Description != failure.Error() {
				t.Errorf("failed phase status = %+v, want Error %q", got, failure)
			}
			var recorded string
			for _, ev := range failed.Events() {
				if ev.Name != "exception" {
					continue
				}
				for _, kv := range ev.Attributes {
					if kv.Key == "exception.message" {
						recorded = kv.Value.AsString()
					}
				}
			}
			if recorded != failure.Error() {
				t.Errorf("failed phase exception.message = %q, want %q", recorded, failure)
			}

			ok := spanNamed(t, sr, "secant.oidc_token")
			if got := ok.Status().Code; got != codes.Unset {
				t.Errorf("successful phase status = %v, want Unset", got)
			}
			if got := len(ok.Events()); got != 0 {
				t.Errorf("successful phase has %d events, want none", got)
			}

			// The error doesn't change what the Recorder counts.
			if got := rec.Stats()[Fulcio].Calls; got != 1 {
				t.Errorf("fulcio calls = %d, want 1", got)
			}
		})
	}
}

func TestObserveBackdatesSpan(t *testing.T) {
	ctx, root, sr := recordSpans(t)

	before := time.Now()
	Observe(ctx, RekorRateLimitWait, time.Second)

	s := spanNamed(t, sr, "secant.rekor_rate_limit_wait")
	if got := s.EndTime().Sub(s.StartTime()); got != time.Second {
		t.Errorf("span lasted %v, want 1s", got)
	}
	if s.EndTime().Before(before) {
		t.Errorf("span ended at %v, before Observe was called at %v", s.EndTime(), before)
	}
	if got, want := s.Parent().SpanID(), root.SpanContext().SpanID(); got != want {
		t.Errorf("parent = %v, want the caller's span %v", got, want)
	}
}

// TestTransportEmitsNoSpans pins that per-request phases leave tracing to the
// caller's transport, so a trace doesn't show each request twice.
func TestTransportEmitsNoSpans(t *testing.T) {
	ctx, _, sr := recordSpans(t)
	ctx, rec := NewContext(ctx)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/v2/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: RegistryTransport(nil)}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	if got := rec.Stats()[RegistryAuth].Calls; got != 1 {
		t.Errorf("registry_auth calls = %d, want 1", got)
	}
	if got := sr.Ended(); len(got) != 0 {
		t.Errorf("transport emitted %d spans, want none", len(got))
	}
}

// TestUntracedContextEmitsNoSpans pins that a phase outside any trace starts
// no root span of its own, even with a tracer provider configured.
func TestUntracedContextEmitsNoSpans(t *testing.T) {
	_, _, sr := recordSpans(t)
	ctx, rec := NewContext(context.Background())

	Start(ctx, Fulcio)(nil)
	got, done := StartSpan(ctx, OIDCToken)
	done(nil)
	Observe(ctx, RekorRateLimitWait, time.Millisecond)

	if got != ctx {
		t.Error("StartSpan returned a new context for an untraced one")
	}
	if n := len(sr.Ended()); n != 0 {
		t.Errorf("emitted %d spans, want none", n)
	}
	if n := len(rec.Stats()); n != 3 {
		t.Errorf("recorded %d phases, want 3", n)
	}
}

// BenchmarkStartNoProvider measures a phase with the default global tracer
// provider, as in the Terraform provider, which never configures one.
func BenchmarkStartNoProvider(b *testing.B) {
	ctx := context.Background()
	b.ReportAllocs()
	for b.Loop() {
		Start(ctx, Fulcio)(nil)
	}
}
