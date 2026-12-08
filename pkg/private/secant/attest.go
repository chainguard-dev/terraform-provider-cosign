package secant

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"

	rekordsse "github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/models/dsse"
	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/models/intoto"
	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/phase"
	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/rekor"
	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/tlog"
	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/types"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	intotov1 "github.com/in-toto/attestation/go/v1"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/cosign/v3/pkg/cosign/attestation"
	cbundle "github.com/sigstore/cosign/v3/pkg/cosign/bundle"
	"github.com/sigstore/cosign/v3/pkg/oci"
	"github.com/sigstore/cosign/v3/pkg/oci/mutate"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/cosign/v3/pkg/oci/static"
	ctypes "github.com/sigstore/cosign/v3/pkg/types"
	"github.com/sigstore/rekor/pkg/generated/client"
	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature/options"
	"golang.org/x/sync/errgroup"
)

var (
	dsseType   = "dsse"
	intotoType = "intoto"
)

// RekorRateLimiter is used to throttle calls to Rekor v1 when signing or
// attesting images in order to stay within the rate limits. Defaults to a
// 5 QPS limit. Aliased to tlog.RekorRateLimiter so the same instance governs
// both the pre-call waits here and the retry-time waits inside tlog.Upload;
// change its rate with SetLimit rather than replacing it.
var RekorRateLimiter = tlog.RekorRateLimiter

// RekorV2RateLimiter throttles BundleSigner's Rekor v2 uploads, separately
// from RekorRateLimiter. Defaults to 10 QPS; hosts can change it with
// SetLimit. Aliased to tlog.RekorV2RateLimiter.
var RekorV2RateLimiter = tlog.RekorV2RateLimiter

// AttestConcurrency bounds how many of one subject's Rekor uploads AttestEntity
// keeps in flight at once. The Rekor round trip is what each statement waits
// on, so overlapping the uploads takes a subject with N statements from N round
// trips down to about ceil(N / AttestConcurrency). RekorRateLimiter still
// governs the overall request rate; this only changes how much of that budget
// one subject may use at once.
//
// For AttestBundle the limit applies to each call rather than to each subject:
// one call requests at most AttestConcurrency bundle signatures at once, across
// all of its subjects. The same number bounds how many subjects the call
// handles at once and how many signing workers each of those subjects runs, so
// a call holds at most AttestConcurrency * (AttestConcurrency + 1) goroutines
// however many statements it is given. Calls made concurrently each get their
// own limit.
//
// Values below 1 are treated as 1, which is the sequential behaviour.
var AttestConcurrency = 8

// attestConcurrencyLimit converts AttestConcurrency into an errgroup limit.
func attestConcurrencyLimit() int {
	if AttestConcurrency < 1 {
		return 1
	}
	return AttestConcurrency
}

// RegisterMetrics registers secant's collectors with r. Hosts that scrape
// metrics call this once (typically with prometheus.DefaultRegisterer); the
// Terraform provider never does, so its observations stay uncollected.
func RegisterMetrics(r prometheus.Registerer) error {
	if err := tlog.RegisterMetrics(r); err != nil {
		return err
	}
	return phase.RegisterMetrics(r)
}

// NewStatement generates a statement for use in Attest.
func NewStatement(digest name.Digest, predicate io.Reader, ptype string) (*types.Statement, error) {
	h, err := v1.NewHash(digest.Identifier())
	if err != nil {
		return nil, err
	}

	sh, err := attestation.GenerateStatement(attestation.GenerateOpts{
		Predicate: predicate,
		Type:      ptype,
		Digest:    h.Hex,
		Repo:      digest.Repository.String(),
	})
	if err != nil {
		return nil, err
	}

	payload, err := json.Marshal(sh)
	if err != nil {
		return nil, fmt.Errorf("marshaling statement: %w", err)
	}

	return &types.Statement{
		Digest:  digest,
		Type:    ptype,
		Payload: payload,
	}, nil
}

// NewMultiSubjectStatements generates one statement whose subject list names
// every digest, in the order given, and returns it once per digest: element i
// has Digest digests[i], and all elements share the same Payload.
//
// AttestBundle signs a payload shared this way once and writes the resulting
// bundle as a referrer of each digest, so an attestation that is true of
// several digests (an image index and its per-platform manifests, say) costs
// one transparency-log entry instead of one per digest. Verifiers accept the
// bundle on any of the digests, because an in-toto statement matches when the
// artifact is among its subjects.
//
// The predicate has to be true of every subject, and everyone who can read the
// attestation on one digest learns the others. Pass the digests in a stable
// order so that a repeat produces the same payload. A single digest yields
// exactly the statement NewStatement does.
func NewMultiSubjectStatements(digests []name.Digest, predicate io.Reader, ptype string) ([]*types.Statement, error) {
	if len(digests) == 0 {
		return nil, fmt.Errorf("no digests to attest")
	}
	if err := checkDistinctDigests(digests); err != nil {
		return nil, err
	}

	first, err := v1.NewHash(digests[0].Identifier())
	if err != nil {
		return nil, err
	}
	sh, err := attestation.GenerateStatement(attestation.GenerateOpts{
		Predicate: predicate,
		Type:      ptype,
		Digest:    first.Hex,
		Repo:      digests[0].Repository.String(),
	})
	if err != nil {
		return nil, err
	}
	for _, d := range digests[1:] {
		h, err := v1.NewHash(d.Identifier())
		if err != nil {
			return nil, err
		}
		sh.Subject = append(sh.Subject, &intotov1.ResourceDescriptor{
			Name:   d.Repository.String(),
			Digest: map[string]string{h.Algorithm: h.Hex},
		})
	}

	payload, err := json.Marshal(sh)
	if err != nil {
		return nil, fmt.Errorf("marshaling statement: %w", err)
	}

	statements := make([]*types.Statement, 0, len(digests))
	for _, d := range digests {
		statements = append(statements, &types.Statement{
			Digest:  d,
			Type:    ptype,
			Payload: payload,
		})
	}
	return statements, nil
}

// checkDistinctDigests rejects a subject list that names a digest twice.
func checkDistinctDigests(digests []name.Digest) error {
	seen := make(map[string]struct{}, len(digests))
	for _, d := range digests {
		key := d.String()
		if _, ok := seen[key]; ok {
			return fmt.Errorf("digest %q listed more than once", key)
		}
		seen[key] = struct{}{}
	}
	return nil
}

// AttestEntity is roughly equivalent to cosign attest.
// It operates on the provided oci.SignedEntity without interacting with the registry.
func AttestEntity(ctx context.Context, se oci.SignedEntity, conflict string, statements []*types.Statement, sv types.CosignerSignerVerifier, rekorClient *client.Rekor, opts ...AttestOption) (oci.SignedEntity, error) {
	if len(statements) == 0 {
		return se, nil
	}
	attestOpts, err := makeAttestOptions(opts)
	if err != nil {
		return nil, fmt.Errorf("initializing attest options: %w", err)
	}
	digest := statements[0].Digest
	atts, err := se.Attestations()
	if err != nil {
		return nil, fmt.Errorf("fetching attestations: %w", err)
	}

	sigs, err := atts.Get()
	if err != nil {
		return nil, fmt.Errorf("getting attestations: %w", err)
	}

	statements, err = newStatements(statements, sigs, conflict)
	if err != nil {
		return nil, fmt.Errorf("failed to determine new statements: %w", err)
	}

	// If there are no net new statements, we can return the original SignedEntity directly.
	if len(statements) == 0 {
		return se, nil
	}

	if RekorRateLimiter != nil {
		// Wait to ensure we don't hit Rekor rate limits.
		// Wait up front for enough tokens to attest all statements to reduce likelihood of partial failure due to context cancellation.
		if err := RekorRateLimiter.WaitN(ctx, len(statements)); err != nil {
			return nil, fmt.Errorf("waiting for rekor rate limiter: %w", err)
		}
	}
	// Make sure these statements are all for the same subject before signing
	// any of them.
	for _, statement := range statements {
		if digest != statement.Digest {
			return nil, fmt.Errorf("mismatched attestations: %s != %s", digest.String(), statement.Digest.String())
		}
	}

	// Sign the statements and build their Rekor entries one at a time. Signing
	// is local work, and this keeps AttestEntity from requiring a signer that
	// is safe for concurrent use.
	pending := make([]*pendingAttestation, len(statements))
	for i, statement := range statements {
		p, err := proposeAttestation(ctx, statement, sv, attestOpts)
		if err != nil {
			return nil, err
		}
		pending[i] = p
	}

	// Upload the entries to Rekor with bounded overlap; see AttestConcurrency.
	entries := make([]*models.LogEntryAnon, len(pending))
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(attestConcurrencyLimit())
	for i, p := range pending {
		g.Go(func() error {
			entry, err := tlog.Upload(gctx, rekorClient, p.entry)
			if err != nil {
				return fmt.Errorf("uploading to rekor (predicate type %q): %w", p.statement.Type, err)
			}
			entries[i] = entry
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}

	// Attach in the order the statements were given, so the resulting entity
	// is the same as the sequential one.
	for i, p := range pending {
		att, err := p.attestation(entries[i])
		if err != nil {
			return nil, err
		}

		signOpts := []mutate.SignOption{}
		if conflict != Append {
			signOpts = append(signOpts, mutate.WithReplaceOp(replacePredicate(p.predicateType)))
		}

		// Attach the attestation to the entity.
		se, err = mutate.AttachAttestationToEntity(se, att, signOpts...)
		if err != nil {
			return nil, err
		}
	}
	return se, nil
}

// pendingAttestation is a signed statement whose Rekor entry has been proposed
// but not uploaded yet.
type pendingAttestation struct {
	statement     *types.Statement
	predicateType string
	envelope      []byte
	rawCert       []byte
	rawChain      []byte
	entry         models.ProposedEntry
}

// proposeAttestation signs one statement and builds the Rekor entry for it.
func proposeAttestation(ctx context.Context, statement *types.Statement, sv types.CosignerSignerVerifier, attestOpts *attestOptions) (*pendingAttestation, error) {
	predicateType, err := parsePredicateType(statement.Type)
	if err != nil {
		return nil, err
	}

	pae := dsse.PAE(ctypes.IntotoPayloadType, statement.Payload)
	signed, err := sv.SignMessage(bytes.NewReader(pae), options.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("signing pae: %w", err)
	}

	env := dsse.Envelope{
		PayloadType: ctypes.IntotoPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(statement.Payload),
		Signatures: []dsse.Signature{
			{
				Sig: base64.StdEncoding.EncodeToString(signed),
			},
		},
	}

	envelope, err := json.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("marshaling envelope: %w", err)
	}

	// Use the inner Cosigner to safely generate a valid sig, then graft its values on our attestation.
	sig, err := sv.Cosign(ctx, bytes.NewReader(envelope))
	if err != nil {
		return nil, fmt.Errorf("signing envelope: %w", err)
	}

	cert, err := sig.Cert()
	if err != nil {
		return nil, err
	}

	rawCert, err := cryptoutils.MarshalCertificateToPEM(cert)
	if err != nil {
		return nil, err
	}

	chain, err := sig.Chain()
	if err != nil {
		return nil, err
	}

	rawChain, err := cryptoutils.MarshalCertificatesToPEM(chain)
	if err != nil {
		return nil, fmt.Errorf("marshaling chain: %w", err)
	}

	var e models.ProposedEntry
	switch attestOpts.rekorEntryType {
	case intotoType:
		e, err = intoto.Entry(ctx, envelope, rawCert)
		if err != nil {
			return nil, fmt.Errorf("creating intoto entry: %w", err)
		}
	case dsseType:
		e, err = rekordsse.Entry(ctx, envelope, rawCert)
		if err != nil {
			return nil, fmt.Errorf("creating dsse entry: %w", err)
		}
	default:
		return nil, fmt.Errorf("invalid rekor entry type: %q", attestOpts.rekorEntryType)
	}

	return &pendingAttestation{
		statement:     statement,
		predicateType: predicateType,
		envelope:      envelope,
		rawCert:       rawCert,
		rawChain:      rawChain,
		entry:         e,
	}, nil
}

// attestation wraps the signed envelope and its uploaded Rekor entry as an
// attestation ready to attach.
func (p *pendingAttestation) attestation(entry *models.LogEntryAnon) (oci.Signature, error) {
	opts := []static.Option{
		static.WithCertChain(p.rawCert, p.rawChain),
		static.WithBundle(tlog.EntryToBundle(entry)),
		static.WithLayerMediaType(ctypes.DssePayloadType),
		static.WithAnnotations(map[string]string{
			"predicateType": p.predicateType,
		}),
	}
	return static.NewAttestation(p.envelope, opts...)
}

// Attest is roughly equivalent to cosign attest.
// The only real implementation of types.CosignerSignerVerifier is fulcio.SignerVerifier.
func Attest(ctx context.Context, conflict string, statements []*types.Statement, sv types.CosignerSignerVerifier, rekorClient *client.Rekor, ropt []remote.Option, opts ...AttestOption) error {
	if len(statements) == 0 {
		return nil
	}
	digest := statements[0].Digest

	// We don't actually need to access the remote entity to attach things to it
	// so we use a placeholder here.
	ropts := []ociremote.Option{ociremote.WithRemoteOptions(ropt...)}
	se := ociremote.SignedUnknown(digest, ropts...)

	newSE, err := AttestEntity(ctx, se, conflict, statements, sv, rekorClient, opts...)
	if err != nil {
		return fmt.Errorf("attesting: %w", err)
	}

	// If the signed entity hasn't changed, we can skip the write entirely
	if se == newSE {
		return nil
	}
	// Publish the attestations associated with this entity
	return ociremote.WriteAttestations(digest.Repository, newSE, ropts...)
}

var predicateTypeMap = map[string]string{
	"custom":         "https://cosign.sigstore.dev/attestation/v1",
	"slsaprovenance": "https://slsa.dev/provenance/v0.2",
	"spdx":           "https://spdx.dev/Document",
	"spdxjson":       "https://spdx.dev/Document",
	"cyclonedx":      "https://cyclonedx.org/bom",
	"link":           "https://in-toto.io/Link/v1",
	"vuln":           "https://cosign.sigstore.dev/attestation/vuln/v1",
}

func parsePredicateType(t string) (string, error) {
	uri, ok := predicateTypeMap[t]
	if !ok {
		if _, err := url.ParseRequestURI(t); err != nil {
			return "", fmt.Errorf("invalid predicate type: %s", t)
		}
		uri = t
	}
	return uri, nil
}

// Returns only the statements that we actually need to write.
// This allows us to send less traffic to rekor, which means we throttle less.
func newStatements[S sigsubset](statements []*types.Statement, sigs []S, conflict string) ([]*types.Statement, error) {
	if conflict == Append {
		return statements, nil
	}

	needed := map[string]struct{}{}

	// Group desired statements by predicateType.
	ptToStatements := map[string][]*types.Statement{}
	for _, statement := range statements {
		pt, err := parsePredicateType(statement.Type)
		if err != nil {
			return nil, err
		}

		stmts, ok := ptToStatements[pt]
		if !ok {
			stmts = []*types.Statement{}
		}
		stmts = append(stmts, statement)
		ptToStatements[pt] = stmts
	}

	// Group existing statements by predicateType.
	ptToSigs := map[string][]sigsubset{}
	for _, sig := range sigs {
		pt, err := getPredicateType(sig)
		if err != nil {
			return nil, err
		}

		sigs, ok := ptToSigs[pt]
		if !ok {
			sigs = []sigsubset{}
		}
		sigs = append(sigs, sig)
		ptToSigs[pt] = sigs
	}

	for pt, stmts := range ptToStatements {
		// This is user error giving us multiple predicateTypes because we would overwrite one of them.
		if len(stmts) != 1 {
			return nil, fmt.Errorf("expected 1 statement per predicateType, saw %d for %q", len(stmts), pt)
		}

		stmt := stmts[0]

		// There are no existing statements with this predicateType, so we need to add it,
		// or there are multiple statements with this predicateType, so we want to replace them with one.
		sigs, ok := ptToSigs[pt]
		if !ok || len(sigs) != 1 {
			needed[stmt.Type] = struct{}{}
			continue
		}

		if conflict == Replace {
			needed[stmt.Type] = struct{}{}
			continue
		}

		if conflict != SkipSame {
			return nil, fmt.Errorf("unexpected value for 'conflict': %q", conflict)
		}

		// There is a single existing statement.
		// If the payloadHash is the same, we can skip it, otherwise we want to write the new one.
		sig := sigs[0]
		newHash, _, err := v1.SHA256(bytes.NewReader(stmt.Payload))
		if err != nil {
			return nil, fmt.Errorf("computing statement payloadHash: %w", err)
		}

		bundle, err := sig.Bundle()
		if err != nil {
			return nil, fmt.Errorf("getting sig bundle: %w", err)
		}

		payloadHash, err := rekor.PayloadHash(bundle)
		if err != nil {
			// If we hit this error, it means we are attesting something with an unexpected payload format.
			// We may want to surface a warning and overwrite it because it probably means we switched payload formats.
			// Until then, it means something else (not tf-cosign) added an attestation with a conflicting predicateType,
			// so play it safe and just bail out.
			return nil, fmt.Errorf("getting payloadHash from bundle: %w", err)
		}

		// The new statement is different from the existing one, so we need to replace it.
		if newHash != payloadHash {
			needed[stmt.Type] = struct{}{}
		}
	}

	// This is kinda weird but we do it like this to keep the original order (go maps are random).
	result := []*types.Statement{}
	for _, stmt := range statements {
		if _, ok := needed[stmt.Type]; ok {
			result = append(result, stmt)
		}
	}

	return result, nil
}

type attestOptions struct {
	rekorEntryType string
}

type AttestOption (func(*attestOptions) error)

func makeAttestOptions(opts []AttestOption) (*attestOptions, error) {
	o := &attestOptions{
		rekorEntryType: dsseType,
	}
	for _, opt := range opts {
		if err := opt(o); err != nil {
			return nil, err
		}
	}
	return o, nil
}

// WithRekorEntryType overrides the entry type that is uploaded to Rekor.
func WithRekorEntryType(t string) AttestOption {
	return func(o *attestOptions) error {
		if t != dsseType && t != intotoType {
			return fmt.Errorf("invalid rekor entry type %q", t)
		}
		o.rekorEntryType = t
		return nil
	}
}

// A subset of oci.Signature that we use so we can test this more easily.
type sigsubset interface {
	Annotations() (map[string]string, error)
	Payload() ([]byte, error)
	Bundle() (*cbundle.RekorBundle, error)
}
