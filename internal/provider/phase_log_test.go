package provider

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/phase"
	"github.com/hashicorp/terraform-plugin-log/tflogtest"
)

// TestLogPhases pins the shape of the per-resource timing line: one info log
// with the wall time and, for each phase that ran, its time and call count.
func TestLogPhases(t *testing.T) {
	var out bytes.Buffer
	ctx := tflogtest.RootLogger(context.Background(), &out)
	ctx, rec := phase.NewContext(ctx)

	phase.Observe(ctx, phase.RekorV1, 1500*time.Millisecond)
	phase.Observe(ctx, phase.RekorV1, 500*time.Millisecond)
	phase.Observe(ctx, phase.RegistryWrite, 250*time.Millisecond)

	logPhases(ctx, "cosign_sign", "example.com/repo@sha256:abc", time.Now().Add(-3*time.Second), rec)

	entries, err := tflogtest.MultilineJSONDecode(&out)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d log lines, want 1: %v", len(entries), entries)
	}
	got := entries[0]
	for k, want := range map[string]any{
		"@level":               "info",
		"@message":             "cosign_sign phase timings",
		"image":                "example.com/repo@sha256:abc",
		"rekor_v1_ms":          float64(2000),
		"rekor_v1_calls":       float64(2),
		"registry_write_ms":    float64(250),
		"registry_write_calls": float64(1),
	} {
		if got[k] != want {
			t.Errorf("%s = %v, want %v", k, got[k], want)
		}
	}
	if total, ok := got["total_ms"].(float64); !ok || total < 3000 {
		t.Errorf("total_ms = %v, want at least 3000", got["total_ms"])
	}
	if _, ok := got["fulcio_ms"]; ok {
		t.Errorf("fulcio never ran but was logged: %v", got)
	}
}
