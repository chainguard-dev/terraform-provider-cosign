// TODO: delete this file in favor of ociremote.WriteAttestationNewBundleFormat
// once the upstream cosign change adding a verbatim subject-descriptor option
// merges.

package secant

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	sgbundle "github.com/sigstore/sigstore-go/pkg/bundle"
)

// referrerManifest augments v1.Manifest with the OCI 1.1 top-level artifactType
// field (which go-containerregistry's v1.Manifest does not model) and implements
// remote.Taggable so it can be PUT directly. It mirrors the unexported type of the
// same name in cosign's pkg/oci/remote so the serialized manifest is byte-identical.
type referrerManifest struct {
	v1.Manifest
	ArtifactType string `json:"artifactType,omitempty"`
}

func (r referrerManifest) RawManifest() ([]byte, error) {
	return json.Marshal(r)
}

func (r referrerManifest) MediaType() (types.MediaType, error) {
	return types.OCIManifestSchema1, nil
}

// writeBundleReferrer writes a v0.3 DSSE bundle for d as an OCI referrer. It
// reproduces cosign's ociremote.WriteAttestationNewBundleFormat / WriteReferrer
// manifest layout byte-for-byte so the result is discoverable and verifiable
// identically, with one deliberate difference: a non-nil subject is used verbatim
// as the referrer's subject descriptor, with no HEAD against the registry, so the
// subject manifest need not exist in d's repository (though the descriptor's
// digest must match d's, and it must carry the media type and size). This supports the
// COSIGN_REPOSITORY-style pattern where attestations live in a repository separate
// from (and without) the subject image. A nil subject is resolved via HEAD exactly
// like cosign's WriteReferrer, and any failure (including 404) is an error.
// synthetic relaxes validation of a non-nil subject to allow size 0 (see
// types.Statement.Synthetic).
//
// Everything is written to d.Repository, which the caller has already pointed at the
// desired (possibly override) repository. It returns the digest of the referrer
// manifest it wrote.
func writeBundleReferrer(d name.Digest, bundleBytes []byte, predicateType string, subject *v1.Descriptor, synthetic bool, ropt []remote.Option) (v1.Hash, error) {
	bundleMediaType, err := sgbundle.MediaTypeString("0.3")
	if err != nil {
		return v1.Hash{}, fmt.Errorf("generating bundle media type string: %w", err)
	}

	// Resolved first so that a rejected subject uploads nothing.
	subject, err = subjectDescriptor(d, subject, synthetic, ropt)
	if err != nil {
		return v1.Hash{}, err
	}

	// Empty config layer, matching cosign's writeEmptyConfigLayer. Note the config
	// *blob* uses the image config media type while the config *descriptor* in the
	// manifest below uses the OCI empty media type, exactly as cosign does.
	configLayer := static.NewLayer([]byte("{}"), "application/vnd.oci.image.config.v1+json")
	configDesc, err := layerDescriptor(configLayer)
	if err != nil {
		return v1.Hash{}, fmt.Errorf("describing config layer: %w", err)
	}
	if err := remote.WriteLayer(d.Repository, configLayer, ropt...); err != nil {
		return v1.Hash{}, fmt.Errorf("uploading config layer: %w", err)
	}

	// The bundle itself is the sole layer.
	bundleLayer := static.NewLayer(bundleBytes, types.MediaType(bundleMediaType))
	bundleDesc, err := layerDescriptor(bundleLayer)
	if err != nil {
		return v1.Hash{}, fmt.Errorf("describing bundle layer: %w", err)
	}
	if err := remote.WriteLayer(d.Repository, bundleLayer, ropt...); err != nil {
		return v1.Hash{}, fmt.Errorf("uploading bundle layer: %w", err)
	}

	manifest := newReferrerManifest(configDesc, bundleDesc, subject, bundleMediaType, predicateType)

	manifestBytes, err := manifest.RawManifest()
	if err != nil {
		return v1.Hash{}, fmt.Errorf("marshaling referrer manifest: %w", err)
	}
	manifestDigest, _, err := v1.SHA256(bytes.NewReader(manifestBytes))
	if err != nil {
		return v1.Hash{}, fmt.Errorf("digesting referrer manifest: %w", err)
	}
	if err := remote.Put(d.Digest(manifestDigest.String()), manifest, ropt...); err != nil {
		return v1.Hash{}, fmt.Errorf("uploading referrer manifest for %q: %w", d.String(), err)
	}
	return manifestDigest, nil
}

// newReferrerManifest assembles the OCI 1.1 referrer manifest for a bundle
// attestation, mirroring cosign's layout (see writeBundleReferrer).
func newReferrerManifest(configDesc, bundleDesc v1.Descriptor, subject *v1.Descriptor, bundleMediaType, predicateType string) referrerManifest {
	bundleDesc.Annotations = map[string]string{
		"org.opencontainers.image.title": fmt.Sprintf("%s-%s.sigstore.json", bundleDesc.Digest.Algorithm, bundleDesc.Digest.Hex),
	}
	return referrerManifest{
		Manifest: v1.Manifest{
			SchemaVersion: 2,
			MediaType:     types.OCIManifestSchema1,
			Config: v1.Descriptor{
				MediaType:    types.MediaType("application/vnd.oci.empty.v1+json"),
				ArtifactType: bundleMediaType,
				Digest:       configDesc.Digest,
				Size:         configDesc.Size,
			},
			Layers:  []v1.Descriptor{bundleDesc},
			Subject: subject,
			Annotations: map[string]string{
				"org.opencontainers.image.created": time.Now().UTC().Format(time.RFC3339),
				"dev.sigstore.bundle.content":      "dsse-envelope",
				ociremote.BundlePredicateType:      predicateType,
			},
		},
		ArtifactType: bundleMediaType,
	}
}

// layerDescriptor builds an OCI descriptor for an already-constructed layer.
func layerDescriptor(layer v1.Layer) (v1.Descriptor, error) {
	mt, err := layer.MediaType()
	if err != nil {
		return v1.Descriptor{}, fmt.Errorf("layer media type: %w", err)
	}
	dig, err := layer.Digest()
	if err != nil {
		return v1.Descriptor{}, fmt.Errorf("layer digest: %w", err)
	}
	sz, err := layer.Size()
	if err != nil {
		return v1.Descriptor{}, fmt.Errorf("layer size: %w", err)
	}
	return v1.Descriptor{MediaType: mt, Digest: dig, Size: sz}, nil
}

// subjectDescriptor returns the OCI descriptor for d's subject. A non-nil subject
// is validated (see validateSubjectDescriptor) and returned verbatim with no
// network call. A nil subject is resolved via HEAD, where any failure —
// including 404 — is an error, matching cosign's WriteReferrer.
func subjectDescriptor(d name.Digest, subject *v1.Descriptor, synthetic bool, ropt []remote.Option) (*v1.Descriptor, error) {
	if subject != nil {
		if err := validateSubjectDescriptor(d, subject, synthetic); err != nil {
			return nil, err
		}
		return subject, nil
	}

	desc, err := remote.Head(d, ropt...)
	if err != nil {
		return nil, fmt.Errorf("resolving subject descriptor for %q: %w", d.String(), err)
	}
	return &v1.Descriptor{
		MediaType: desc.MediaType,
		Digest:    desc.Digest,
		Size:      desc.Size,
	}, nil
}

// validateSubjectDescriptor rejects a caller-supplied subject descriptor that
// would produce an invalid or undiscoverable referrer. The OCI image spec
// requires a descriptor's mediaType and size, and tools that copy referrers
// with their subjects, such as oras copy --recursive, fail on a digest-only
// descriptor. A descriptor for a different digest would be indexed by the
// registry under that digest, leaving the referrer undiscoverable via d and
// invisible to conflict resolution. A synthetic subject exists in no registry,
// so it may have size 0 (see types.Statement.Synthetic).
func validateSubjectDescriptor(d name.Digest, subject *v1.Descriptor, synthetic bool) error {
	if subject.Digest.String() != d.DigestStr() {
		return fmt.Errorf("subject descriptor digest %q does not match %q", subject.Digest.String(), d.String())
	}
	if subject.MediaType == "" {
		return fmt.Errorf("subject descriptor for %q has no media type", d.String())
	}
	if synthetic && subject.Size == 0 {
		return nil
	}
	if subject.Size <= 0 {
		return fmt.Errorf("subject descriptor for %q has size %d, want the manifest's size", d.String(), subject.Size)
	}
	return nil
}
