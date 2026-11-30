package secant

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/phase"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/rekor/pkg/generated/client"
)

// timedRemoteOptions are the registry options the provider builds: the caller's
// context, and a transport that times each request by phase.
func timedRemoteOptions(ctx context.Context) []remote.Option {
	return []remote.Option{
		remote.WithContext(ctx),
		remote.WithTransport(phase.RegistryTransport(remote.DefaultTransport)),
	}
}

func wantPhase(t *testing.T, stats map[string]phase.Stat, name string, calls int, atLeast time.Duration) {
	t.Helper()
	got := stats[name]
	if got.Calls != calls {
		t.Errorf("%s calls = %d, want %d (all phases: %+v)", name, got.Calls, calls, stats)
	}
	if got.Total < atLeast {
		t.Errorf("%s total = %v, want at least %v", name, got.Total, atLeast)
	}
}

// TestSignRecordsPhases pins that a legacy sign of an index records its Rekor
// uploads, its rate limiter waits and its registry reads and writes.
func TestSignRecordsPhases(t *testing.T) {
	repo := setupTestRepo(t)
	idx, err := random.Index(1024, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(repo.Tag("latest"), idx); err != nil {
		t.Fatal(err)
	}
	h, err := idx.Digest()
	if err != nil {
		t.Fatal(err)
	}

	const delay = 20 * time.Millisecond
	rekorClient := &client.Rekor{Entries: &slowRekorEntries{delay: delay}}

	ctx, rec := phase.NewContext(context.Background())
	if err := Sign(ctx, SkipSame, nil, newTestCosigner(t), rekorClient, []name.Digest{repo.Digest(h.String())}, timedRemoteOptions(ctx)); err != nil {
		t.Fatalf("Sign() = %v", err)
	}

	// The walk signs the index and its two children: three Rekor uploads, each
	// behind one rate limiter wait.
	stats := rec.Stats()
	wantPhase(t, stats, phase.RekorV1, 3, 3*delay)
	wantPhase(t, stats, phase.RekorRateLimitWait, 3, 0)
	if stats[phase.RegistryRead].Calls == 0 {
		t.Errorf("no registry reads recorded: %+v", stats)
	}
	// Each of the three signatures is at least one manifest PUT.
	if got := stats[phase.RegistryWrite].Calls; got < 3 {
		t.Errorf("registry_write calls = %d, want at least 3: %+v", got, stats)
	}
	if stats[phase.RegistryAuth].Calls == 0 {
		t.Errorf("no registry ping recorded: %+v", stats)
	}
}

// TestAttestRecordsPhases pins the same for a legacy attest.
func TestAttestRecordsPhases(t *testing.T) {
	repo := setupTestRepo(t)
	digest := repo.Digest("sha256:" + "c0ffee0000000000000000000000000000000000000000000000000000000000")
	statements := newStatementsForDigest(t, digest, []string{"spdx", "cyclonedx", "custom"})

	const delay = 20 * time.Millisecond
	rekorClient := &client.Rekor{Entries: &slowRekorEntries{delay: delay}}

	ctx, rec := phase.NewContext(context.Background())
	if err := Attest(ctx, SkipSame, statements, newTestCosigner(t), rekorClient, timedRemoteOptions(ctx)); err != nil {
		t.Fatalf("Attest() = %v", err)
	}

	// One upload per statement, and one rate limiter wait for all of them.
	stats := rec.Stats()
	wantPhase(t, stats, phase.RekorV1, 3, 3*delay)
	wantPhase(t, stats, phase.RekorRateLimitWait, 1, 0)
	if stats[phase.RegistryRead].Calls == 0 || stats[phase.RegistryWrite].Calls == 0 {
		t.Errorf("registry reads and writes not both recorded: %+v", stats)
	}
}

type fakeTransparency struct {
	delay time.Duration
	err   error
}

func (f *fakeTransparency) GetTransparencyLogEntry(context.Context, []byte, *protobundle.Bundle) error {
	time.Sleep(f.delay)
	return f.err
}

// TestTimedTransparencyRecordsRekor pins that the bundle path's transparency
// log upload is recorded under its Rekor version, whether or not it succeeds.
func TestTimedTransparencyRecordsRekor(t *testing.T) {
	const delay = 15 * time.Millisecond
	ctx, rec := phase.NewContext(context.Background())

	v2 := &timedTransparency{phase: phase.RekorV2, inner: &fakeTransparency{delay: delay}}
	if err := v2.GetTransparencyLogEntry(ctx, nil, nil); err != nil {
		t.Fatal(err)
	}
	failed := errors.New("rekor is down")
	v1 := &timedTransparency{phase: phase.RekorV1, inner: &fakeTransparency{delay: delay, err: failed}}
	if err := v1.GetTransparencyLogEntry(ctx, nil, nil); !errors.Is(err, failed) {
		t.Fatalf("err = %v, want %v", err, failed)
	}

	stats := rec.Stats()
	wantPhase(t, stats, phase.RekorV2, 1, delay)
	wantPhase(t, stats, phase.RekorV1, 1, delay)
}
