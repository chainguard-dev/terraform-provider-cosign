package tlog

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/phase"
	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/prometheus/client_golang/prometheus"
	cbundle "github.com/sigstore/cosign/v3/pkg/cosign/bundle"
	"github.com/sigstore/rekor/pkg/generated/client"
	"github.com/sigstore/rekor/pkg/generated/client/entries"
	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"golang.org/x/time/rate"
)

// RekorRateLimiter throttles calls to Rekor v1 (including retries from
// createLogEntryWithRetry) to stay within its public-good rate limit. Defaults
// to 5 QPS with a burst of 50.
var RekorRateLimiter = NewRateLimiter("v1", 5, 50)

// RekorV2RateLimiter throttles Rekor v2 uploads from BundleSigner. It is
// separate from RekorRateLimiter so that legacy v1 uploads made while dual
// signing don't spend the v2 budget. The default of 10 QPS matches the
// public-good log's per-IP limit; BundleSigner retries the 429s that the
// server sends when it is over its own limit, so this is only a ceiling.
var RekorV2RateLimiter = NewRateLimiter("v2", 10, 50)

// rekorWaitSeconds is left unregistered so only hosts that opt in via
// RegisterMetrics gather it.
var rekorWaitSeconds = prometheus.NewHistogramVec(prometheus.HistogramOpts{
	Name:    "secant_rekor_rate_limiter_wait_duration_seconds",
	Help:    "Seconds spent blocked acquiring tokens from the Rekor rate limiter.",
	Buckets: prometheus.ExponentialBuckets(0.001, 3, 12),
}, []string{"log"})

// RegisterMetrics registers the tlog collectors with r. Hosts that scrape
// metrics call this once; the Terraform provider never does.
func RegisterMetrics(r prometheus.Registerer) error {
	return r.Register(rekorWaitSeconds)
}

// RateLimiter throttles acquires and records how long each one blocks.
type RateLimiter struct {
	limiter *rate.Limiter
	wait    prometheus.Observer
}

// NewRateLimiter returns a limiter allowing qps tokens per second with the
// given burst. log labels its wait-duration observations.
func NewRateLimiter(log string, qps float64, burst int) *RateLimiter {
	return &RateLimiter{
		limiter: rate.NewLimiter(rate.Limit(qps), burst),
		wait:    rekorWaitSeconds.WithLabelValues(log),
	}
}

// SetLimit changes the rate and burst. It is safe to call while other
// goroutines wait, so a host can size the limiter at startup without swapping
// out the instance that secant's call sites share.
func (r *RateLimiter) SetLimit(qps float64, burst int) {
	r.limiter.SetLimit(rate.Limit(qps))
	r.limiter.SetBurst(burst)
}

// Wait blocks until one token is available or ctx is done.
func (r *RateLimiter) Wait(ctx context.Context) error {
	return r.WaitN(ctx, 1)
}

// WaitN blocks until n tokens are available or ctx is done, and records how
// long it waited.
func (r *RateLimiter) WaitN(ctx context.Context, n int) error {
	start := time.Now()
	err := r.limiter.WaitN(ctx, n)
	r.wait.Observe(time.Since(start).Seconds())
	phase.Observe(ctx, phase.RekorRateLimitWait, time.Since(start))
	return err
}

const createLogEntryMaxAttempts = 5

// Exposed as a var so tests can shrink the delay.
var createLogEntryInitialBackoff = 500 * time.Millisecond

func Upload(ctx context.Context, rekorClient *client.Rekor, pe models.ProposedEntry) (_ *models.LogEntryAnon, err error) {
	ctx, done := phase.StartSpan(ctx, phase.RekorV1)
	// A conflict recovered from the existing entry returns nil, so its span
	// stays unset.
	defer func() { done(err) }()
	params := entries.NewCreateLogEntryParams()
	params.SetProposedEntry(pe)
	resp, err := createLogEntryWithRetry(ctx, func() (*entries.CreateLogEntryCreated, error) {
		return rekorClient.Entries.CreateLogEntryContext(ctx, params)
	})
	if err != nil {
		// If the entry already exists, we get a specific error.
		if existsErr, ok := errors.AsType[*entries.CreateLogEntryConflict](err); ok {
			fmt.Fprintln(os.Stderr, "Signature already exists.")
			uriSplit := strings.Split(existsErr.Location.String(), "/")
			uuid := uriSplit[len(uriSplit)-1]
			e, err := getTlogEntry(ctx, rekorClient, uuid)
			if err != nil {
				return nil, err
			}
			rekorPubsFromAPI, err := rekorPubsFromClient(rekorClient)
			if err != nil {
				return nil, err
			}
			return e, verifyTLogEntryOffline(ctx, e, rekorPubsFromAPI)
		}
		return nil, fmt.Errorf("creating log entry: %w", err)
	}
	// UUID is at the end of location
	for _, p := range resp.Payload {
		return &p, nil
	}
	return nil, errors.New("bad response from server")
}

// EntryToBundle converts a log entry into the Rekor bundle attached to a
// signature. Cosign dropped its own copy in v3.1.2 along with the rest of the
// Rekor v1 write path, but kept the RekorBundle and RekorPayload types this
// returns, so only the constructor needed a home here.
//
// A nil return means the entry carried no verification material, and callers
// treat that as "no bundle to attach".
func EntryToBundle(entry *models.LogEntryAnon) *cbundle.RekorBundle {
	if entry.Verification == nil {
		return nil
	}
	return &cbundle.RekorBundle{
		SignedEntryTimestamp: entry.Verification.SignedEntryTimestamp,
		Payload: cbundle.RekorPayload{
			Body:           entry.Body,
			IntegratedTime: *entry.IntegratedTime,
			LogIndex:       *entry.LogIndex,
			LogID:          *entry.LogID,
		},
	}
}

// createLogEntryWithRetry retries create on transient transport errors. The
// underlying retryablehttp client retries at the request level, but does not
// catch errors that surface during response body decoding (notably HTTP/2
// stream errors from Rekor). Between attempts the loop sleeps with
// exponential backoff and then acquires a token from RekorRateLimiter, so
// concurrent retries don't bypass the application-wide rate limit (the first
// attempt's token is paid for by the caller in secant.Sign / secant.Attest,
// before signing, so the Fulcio cert is fresh at upload time).
func createLogEntryWithRetry(ctx context.Context, create func() (*entries.CreateLogEntryCreated, error)) (*entries.CreateLogEntryCreated, error) {
	backoff := createLogEntryInitialBackoff
	for attempt := 1; ; attempt++ {
		resp, err := create()
		if err == nil {
			return resp, nil
		}
		if !isRetryableRekorError(err) || attempt == createLogEntryMaxAttempts {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		if err := RekorRateLimiter.Wait(ctx); err != nil {
			return nil, fmt.Errorf("waiting for rekor rate limiter: %w", err)
		}
		backoff *= 2
	}
}

// isRetryableRekorError reports whether err from CreateLogEntry is worth
// retrying here. Any typed API error — Conflict, BadRequest, or the catch-all
// Default — is terminal at this layer: the underlying retryablehttp client
// already retries 5xx and 429 at the request level. We only need to handle
// untyped transport errors that surface during response body decoding
// (notably HTTP/2 stream errors), which retryablehttp cannot see.
func isRetryableRekorError(err error) bool {
	if err == nil {
		return false
	}
	if _, ok := errors.AsType[*entries.CreateLogEntryConflict](err); ok {
		return false
	}
	if _, ok := errors.AsType[*entries.CreateLogEntryBadRequest](err); ok {
		return false
	}
	if _, ok := errors.AsType[*entries.CreateLogEntryDefault](err); ok {
		return false
	}
	return true
}

func getTlogEntry(ctx context.Context, rekorClient *client.Rekor, entryUUID string) (*models.LogEntryAnon, error) {
	params := entries.NewGetLogEntryByUUIDParams()
	params.SetEntryUUID(entryUUID)
	resp, err := rekorClient.Entries.GetLogEntryByUUIDContext(ctx, params)
	if err != nil {
		return nil, err
	}
	for k, e := range resp.Payload {
		// Validate that request EntryUUID matches the response UUID and response shard ID
		if err := isExpectedResponseUUID(entryUUID, k); err != nil {
			return nil, fmt.Errorf("unexpected entry returned from rekor server: %w", err)
		}
		// Check that body hash matches UUID
		if err := verifyUUID(k, e); err != nil {
			return nil, err
		}
		return &e, nil
	}
	return nil, errors.New("empty response")
}

// verifyTLogEntryOffline verifies a TLog entry against a map of trusted rekorPubKeys indexed
// by log id.
func verifyTLogEntryOffline(_ context.Context, e *models.LogEntryAnon, rekorPubKeys *trustedTransparencyLogPubKeys) error {
	if e.Verification == nil || e.Verification.InclusionProof == nil {
		return errors.New("inclusion proof not provided")
	}

	if rekorPubKeys == nil || rekorPubKeys.Keys == nil {
		return errors.New("no trusted rekor public keys provided")
	}
	// Make sure all the rekorPubKeys are ecsda.PublicKeys
	for k, v := range rekorPubKeys.Keys {
		if _, ok := v.(*ecdsa.PublicKey); !ok {
			return fmt.Errorf("rekor Public key for LogID %s is not type ecdsa.PublicKey", k)
		}
	}

	hashes := [][]byte{}
	for _, h := range e.Verification.InclusionProof.Hashes {
		hb, err := hex.DecodeString(h)
		if err != nil {
			return fmt.Errorf("decoding inclusion proof hash %q: %w", h, err)
		}
		hashes = append(hashes, hb)
	}

	rootHash, err := hex.DecodeString(*e.Verification.InclusionProof.RootHash)
	if err != nil {
		return fmt.Errorf("decoding root hash: %w", err)
	}
	bodyStr, ok := e.Body.(string)
	if !ok {
		return fmt.Errorf("expected Body to be a string, got %T", e.Body)
	}
	entryBytes, err := base64.StdEncoding.DecodeString(bodyStr)
	if err != nil {
		return err
	}
	leafHash := rfc6962.DefaultHasher.HashLeaf(entryBytes)

	// Verify the inclusion proof.
	if err := proof.VerifyInclusion(rfc6962.DefaultHasher, uint64(*e.Verification.InclusionProof.LogIndex), uint64(*e.Verification.InclusionProof.TreeSize),
		leafHash, hashes, rootHash); err != nil {
		return fmt.Errorf("verifying inclusion proof: %w", err)
	}

	// Verify rekor's signature over the SET.
	payload := cbundle.RekorPayload{
		Body:           e.Body,
		IntegratedTime: *e.IntegratedTime,
		LogIndex:       *e.LogIndex,
		LogID:          *e.LogID,
	}

	pubKey, ok := rekorPubKeys.Keys[payload.LogID]
	if !ok {
		return errors.New("rekor log public key not found for payload. Check your TUF root (see cosign initialize) or set a custom key with env var SIGSTORE_REKOR_PUBLIC_KEY")
	}
	ecdsaPubKey, ok := pubKey.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("expected ECDSA public key, got %T", pubKey)
	}
	if err := verifySET(payload, []byte(e.Verification.SignedEntryTimestamp), ecdsaPubKey); err != nil {
		return fmt.Errorf("verifying signedEntryTimestamp: %w", err)
	}
	return nil
}

// This is a map of TransparencyLog public keys indexed by log ID that's used
// in verification.
type trustedTransparencyLogPubKeys struct {
	// A map of keys indexed by log ID
	Keys map[string]crypto.PublicKey
}

func verifySET(bundlePayload cbundle.RekorPayload, signature []byte, pub *ecdsa.PublicKey) error {
	contents, err := json.Marshal(bundlePayload)
	if err != nil {
		return fmt.Errorf("marshaling: %w", err)
	}
	canonicalized, err := jsoncanonicalizer.Transform(contents)
	if err != nil {
		return fmt.Errorf("canonicalizing: %w", err)
	}

	// verify the SET against the public key
	hash := sha256.Sum256(canonicalized)
	if !ecdsa.VerifyASN1(pub, hash[:], signature) {
		return fmt.Errorf("unable to verify SET")
	}
	return nil
}

// rekorPubsFromClient returns a RekorPubKey keyed by the log ID from the Rekor client.
// NOTE: This **must not** be used in the verification path, but may be used in the
// sign path to validate return responses are consistent from Rekor.
func rekorPubsFromClient(rekorClient *client.Rekor) (*trustedTransparencyLogPubKeys, error) {
	publicKeys := newTrustedTransparencyLogPubKeys()
	pubOK, err := rekorClient.Pubkey.GetPublicKey(nil)
	if err != nil {
		return nil, fmt.Errorf("unable to fetch rekor public key from rekor: %w", err)
	}
	if err := publicKeys.AddTransparencyLogPubKey([]byte(pubOK.Payload)); err != nil {
		return nil, fmt.Errorf("constructRekorPubKey: %w", err)
	}
	return &publicKeys, nil
}

func newTrustedTransparencyLogPubKeys() trustedTransparencyLogPubKeys {
	return trustedTransparencyLogPubKeys{Keys: make(map[string]crypto.PublicKey, 0)}
}

// AddTransparencyLogPubKey adds a PEM-encoded public key to the map, indexed
// by its log ID.
func (t *trustedTransparencyLogPubKeys) AddTransparencyLogPubKey(pemBytes []byte) error {
	pubKey, err := cryptoutils.UnmarshalPEMToPublicKey(pemBytes)
	if err != nil {
		return err
	}
	keyID, err := GetTransparencyLogID(pubKey)
	if err != nil {
		return err
	}
	t.Keys[keyID] = pubKey
	return nil
}

// GetTransparencyLogID generates a SHA256 hash of a DER-encoded public key.
// (see RFC 6962 S3.2)
// In CT V1 the log id is a hash of the public key.
func GetTransparencyLogID(pub crypto.PublicKey) (string, error) {
	pubBytes, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(pubBytes)
	return hex.EncodeToString(digest[:]), nil
}

// Validates UUID and also shard if present.
func isExpectedResponseUUID(requestEntryUUID string, responseEntryUUID string) error {
	// Comparare UUIDs
	requestUUID, err := getUUID(requestEntryUUID)
	if err != nil {
		return err
	}
	responseUUID, err := getUUID(responseEntryUUID)
	if err != nil {
		return err
	}
	if requestUUID != responseUUID {
		return fmt.Errorf("expected EntryUUID %s got UUID %s", requestEntryUUID, responseEntryUUID)
	}
	// Compare shards if present in both request and response
	requestShardID, err := getTreeUUID(requestEntryUUID)
	if err != nil {
		return err
	}
	responseShardID, err := getTreeUUID(responseEntryUUID)
	if err != nil {
		return err
	}
	if requestShardID == "" || responseShardID == "" {
		return nil
	}

	if requestShardID != responseShardID {
		return fmt.Errorf("expected UUID %s from shard %s: got UUID %s from shard %s", requestEntryUUID, responseEntryUUID, requestShardID, responseShardID)
	}
	return nil
}

func verifyUUID(entryUUID string, e models.LogEntryAnon) error {
	// Verify and get the UUID.
	uid, err := getUUID(entryUUID)
	if err != nil {
		return err
	}
	uuid, err := hex.DecodeString(uid)
	if err != nil {
		return err
	}

	// Verify leaf hash matches hash of the entry body.
	computedLeafHash, err := computeLeafHash(&e)
	if err != nil {
		return err
	}
	if !bytes.Equal(computedLeafHash, uuid) {
		return fmt.Errorf("computed leaf hash did not match UUID")
	}
	return nil
}

const treeIDHexStringLen = 16
const uuidHexStringLen = 64
const entryIDHexStringLen = treeIDHexStringLen + uuidHexStringLen

func getUUID(entryUUID string) (string, error) {
	switch len(entryUUID) {
	case uuidHexStringLen:
		if _, err := hex.DecodeString(entryUUID); err != nil {
			return "", fmt.Errorf("uuid %v is not a valid hex string: %w", entryUUID, err)
		}
		return entryUUID, nil
	case entryIDHexStringLen:
		uid := entryUUID[len(entryUUID)-uuidHexStringLen:]
		return getUUID(uid)
	default:
		return "", fmt.Errorf("invalid ID len %v for %v", len(entryUUID), entryUUID)
	}
}

func computeLeafHash(e *models.LogEntryAnon) ([]byte, error) {
	bodyStr, ok := e.Body.(string)
	if !ok {
		return nil, fmt.Errorf("expected Body to be a string, got %T", e.Body)
	}
	entryBytes, err := base64.StdEncoding.DecodeString(bodyStr)
	if err != nil {
		return nil, err
	}
	return rfc6962.DefaultHasher.HashLeaf(entryBytes), nil
}

func getTreeUUID(entryUUID string) (string, error) {
	switch len(entryUUID) {
	case uuidHexStringLen:
		// No Tree ID provided
		return "", nil
	case entryIDHexStringLen:
		tid := entryUUID[:treeIDHexStringLen]
		return getTreeUUID(tid)
	case treeIDHexStringLen:
		// Check that it's a valid int64 in hex (base 16)
		i, err := strconv.ParseInt(entryUUID, 16, 64)
		if err != nil {
			return "", fmt.Errorf("could not convert treeID %v to int64: %w", entryUUID, err)
		}
		// Check for invalid TreeID values
		if i == 0 {
			return "", fmt.Errorf("0 is not a valid TreeID")
		}
		return entryUUID, nil
	default:
		return "", fmt.Errorf("invalid ID len %v for %v", len(entryUUID), entryUUID)
	}
}
