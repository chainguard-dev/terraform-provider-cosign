package tlog

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/sigstore/rekor/pkg/generated/client/entries"
)

func TestRegisterMetrics(t *testing.T) {
	if err := RegisterMetrics(prometheus.NewRegistry()); err != nil {
		t.Fatalf("RegisterMetrics: %v", err)
	}
}

func TestIsRetryableRekorError(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"conflict", &entries.CreateLogEntryConflict{}, false},
		{"badrequest", &entries.CreateLogEntryBadRequest{}, false},
		{"default-4xx", entries.NewCreateLogEntryDefault(http.StatusForbidden), false},
		{"default-5xx", entries.NewCreateLogEntryDefault(http.StatusBadGateway), false},
		{"http2-stream-error", fmt.Errorf("stream error: stream ID 15; INTERNAL_ERROR; received from peer"), true},
		{"wrapped-conflict", fmt.Errorf("outer: %w", &entries.CreateLogEntryConflict{}), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRetryableRekorError(tc.err); got != tc.want {
				t.Errorf("isRetryableRekorError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestCreateLogEntryWithRetry_RetriesTransient(t *testing.T) {
	defer shrinkRetryBackoff(t)()

	before := waitObservationCount(t)

	var attempts int
	transient := errors.New("stream error: stream ID 1; INTERNAL_ERROR; received from peer")

	got, err := createLogEntryWithRetry(t.Context(), func() (*entries.CreateLogEntryCreated, error) {
		attempts++
		if attempts < 3 {
			return nil, transient
		}
		return &entries.CreateLogEntryCreated{}, nil
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got == nil {
		t.Fatal("expected non-nil response")
	}
	if attempts != 3 {
		t.Errorf("attempts = %d, want 3", attempts)
	}

	// The rate limiter is waited on before each retry, so two failed attempts
	// record two wait observations.
	if got, want := waitObservationCount(t)-before, uint64(attempts-1); got != want {
		t.Errorf("recorded %d wait observations, want %d", got, want)
	}
}

// waitObservationCount returns how many samples rekorWaitSeconds has recorded
// for Rekor v1.
func waitObservationCount(t *testing.T) uint64 {
	t.Helper()
	var m dto.Metric
	metric, ok := rekorWaitSeconds.WithLabelValues("v1").(prometheus.Metric)
	if !ok {
		t.Fatal("rekorWaitSeconds observer is not a prometheus.Metric")
	}
	if err := metric.Write(&m); err != nil {
		t.Fatalf("writing metric: %v", err)
	}
	return m.GetHistogram().GetSampleCount()
}

func TestCreateLogEntryWithRetry_StopsOnConflict(t *testing.T) {
	defer shrinkRetryBackoff(t)()

	var attempts int
	_, err := createLogEntryWithRetry(t.Context(), func() (*entries.CreateLogEntryCreated, error) {
		attempts++
		return nil, &entries.CreateLogEntryConflict{}
	})
	if _, ok := errors.AsType[*entries.CreateLogEntryConflict](err); !ok {
		t.Fatalf("err = %v, want CreateLogEntryConflict", err)
	}
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1 (conflict should not retry)", attempts)
	}
}

func TestCreateLogEntryWithRetry_ExhaustsAttempts(t *testing.T) {
	defer shrinkRetryBackoff(t)()

	var attempts int
	transient := errors.New("stream error: INTERNAL_ERROR")
	_, err := createLogEntryWithRetry(t.Context(), func() (*entries.CreateLogEntryCreated, error) {
		attempts++
		return nil, transient
	})
	if !errors.Is(err, transient) {
		t.Fatalf("err = %v, want %v", err, transient)
	}
	if attempts != createLogEntryMaxAttempts {
		t.Errorf("attempts = %d, want %d", attempts, createLogEntryMaxAttempts)
	}
}

func TestCreateLogEntryWithRetry_AbortsOnContextCancel(t *testing.T) {
	prev := createLogEntryInitialBackoff
	createLogEntryInitialBackoff = time.Hour
	defer func() { createLogEntryInitialBackoff = prev }()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	var attempts int
	_, err := createLogEntryWithRetry(ctx, func() (*entries.CreateLogEntryCreated, error) {
		attempts++
		cancel()
		return nil, errors.New("stream error")
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if attempts != 1 {
		t.Errorf("attempts = %d, want 1 (should abort before second attempt)", attempts)
	}
}

func shrinkRetryBackoff(t *testing.T) func() {
	t.Helper()
	prev := createLogEntryInitialBackoff
	createLogEntryInitialBackoff = time.Millisecond
	return func() { createLogEntryInitialBackoff = prev }
}

// The v1 and v2 limiters have separate buckets and separate wait series, and
// SetLimit resizes a limiter in place.
func TestRateLimitersAreIndependent(t *testing.T) {
	v1 := NewRateLimiter("test-v1", 1, 1)
	v2 := NewRateLimiter("test-v2", 1, 1)

	// Drain v1's only token; v2 must still have one.
	if err := v1.Wait(t.Context()); err != nil {
		t.Fatalf("v1 Wait: %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := v2.Wait(ctx); err != nil {
		t.Fatalf("v2 Wait after draining v1: %v", err)
	}

	// Raising v1's limit refills it fast enough to beat the timeout.
	v1.SetLimit(1000, 10)
	ctx, cancel = context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := v1.WaitN(ctx, 5); err != nil {
		t.Fatalf("v1 WaitN after SetLimit: %v", err)
	}

	count := func(log string) uint64 {
		var m dto.Metric
		metric, ok := rekorWaitSeconds.WithLabelValues(log).(prometheus.Metric)
		if !ok {
			t.Fatal("rekorWaitSeconds observer is not a prometheus.Metric")
		}
		if err := metric.Write(&m); err != nil {
			t.Fatalf("writing metric: %v", err)
		}
		return m.GetHistogram().GetSampleCount()
	}
	if got := count("test-v1"); got != 2 {
		t.Errorf("test-v1 observations = %d, want 2", got)
	}
	if got := count("test-v2"); got != 1 {
		t.Errorf("test-v2 observations = %d, want 1", got)
	}
}
