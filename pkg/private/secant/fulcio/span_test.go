package fulcio

import (
	"context"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/sign"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// spanCapturingProvider records the span its GetCertificate is called under.
type spanCapturingProvider struct {
	sign.CertificateProvider
	got trace.SpanContext
}

func (p *spanCapturingProvider) GetCertificate(ctx context.Context, kp sign.Keypair, opts *sign.CertificateProviderOptions) ([]byte, error) {
	p.got = trace.SpanContextFromContext(ctx)
	return p.CertificateProvider.GetCertificate(ctx, kp, opts)
}

// TestCachingCertProviderEmitsSpans pins that a fetch is a secant.fulcio span
// that the inner provider's requests nest under, and that a caller blocked on
// that fetch gets a secant.fulcio_wait span under its own span.
func TestCachingCertProviderEmitsSpans(t *testing.T) {
	sr := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(sr))
	otel.SetTracerProvider(tp)
	t.Cleanup(func() {
		otel.SetTracerProvider(noop.NewTracerProvider())
		_ = tp.Shutdown(context.Background())
	})

	capture := &spanCapturingProvider{CertificateProvider: newFakeFulcio(t)}
	slow := &slowCertProvider{inner: capture, started: make(chan struct{}, 1), release: make(chan struct{})}
	c := NewCachingCertProvider(slow)
	kp := newKeypair(t)
	opts := &sign.CertificateProviderOptions{IDToken: testJWT(t, identity{"https://issuer.example", "subject"})}

	fetchCtx, fetchRoot := tp.Tracer("test").Start(context.Background(), "fetcher")
	waitCtx, waitRoot := tp.Tracer("test").Start(context.Background(), "waiter")

	errs := make(chan error, 2)
	go func() { _, err := c.GetCertificate(fetchCtx, kp, opts); errs <- err }()
	<-slow.started
	go func() { _, err := c.GetCertificate(waitCtx, kp, opts); errs <- err }()
	time.Sleep(20 * time.Millisecond)
	close(slow.release)
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}

	var fetch, wait sdktrace.ReadOnlySpan
	for _, s := range sr.Ended() {
		switch s.Name() {
		case "secant.fulcio":
			fetch = s
		case "secant.fulcio_wait":
			wait = s
		}
	}
	if fetch == nil || wait == nil {
		t.Fatalf("fulcio span = %v, fulcio_wait span = %v, want both", fetch, wait)
	}
	if got, want := fetch.Parent().SpanID(), fetchRoot.SpanContext().SpanID(); got != want {
		t.Errorf("secant.fulcio parent = %v, want the fetching caller's span %v", got, want)
	}
	if got, want := capture.got.SpanID(), fetch.SpanContext().SpanID(); got != want {
		t.Errorf("inner provider ran under span %v, want secant.fulcio %v", got, want)
	}
	if got, want := wait.Parent().SpanID(), waitRoot.SpanContext().SpanID(); got != want {
		t.Errorf("secant.fulcio_wait parent = %v, want the waiting caller's span %v", got, want)
	}
}
