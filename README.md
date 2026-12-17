# Terraform Provider for [`cosign`](https://github.com/sigstore/cosign)

🚨 **This is a work in progress.** 🚨

https://registry.terraform.io/providers/chainguard-dev/cosign

## Usage

This provides a `cosign_verify` data source, which can be used with any
containerized infrastructure rules to enforce deploy-time policy checking:

```hcl
data "cosign_verify" "example" {
  image  = "cgr.dev/chainguard/static:latest-glibc"
  policy = file("my-policy.yaml")
}

# Use "data.cosign_verify.example.verified_ref" in downstream rules (see below).
```

See provider examples:

- [ECS](./provider-examples/ecs/README.md)


This provider also exposes `cosign_sign` and `cosign_attest` resources that will
sign and attest a provided OCI digest, which is intended to compose with
OCI providers such as [`ko`](https://github.com/ko-build/terraform-provider-ko),
[`apko`](https://github.com/chainguard-dev/terraform-provider-apko), and
[`oci`](https://github.com/chainguard-dev/terraform-provider-oci).

Here is an example using the `ko` provider building on the verified base image
above:

```hcl
# This is simply for illustration purposes!
resource "ko_build" "image-build" {
  base_image  = data.cosign_verify.example.verified_ref
  importpath  = "..."
  repo        = var.where-to-publish
}

resource "cosign_sign" "example" {
  image = ko_build.image-build.image_ref

  // Optional annotations to include in the signed payload, like
  // "cosign sign -a commit=...".
  annotations = {
    commit = var.commit-sha
  }
}

resource "cosign_attest" "example" {
  image          = cosign_sign.example.signed_ref

  predicates {
    type = "https://example.com/my/predicate/type"
    json = jsonencode({
      // Your claim here!
    })
  }

  // Inlining e.g. huge SBOMs will slow down terraform a lot, so reference a file.
  predicates {
    type = "https://example.com/my/predicate/too-big-for-terraform.tfstate"
    file = {
      path   = "/tmp/giant-file.json"
      sha256 = "74af7407b59f9021f76a6f9ee66149c5df1ef6442617a805a7860ce18074158d"
    }
  }
}

# Reference cosign_attest.example.attested_ref to ensure we wait for all of the
# metadata to be published.
```

## Disabling

The provider will skip signing/attesting when ambient credentials are not
present, but can also be explicitly disabled by setting `TF_COSIGN_DISABLE` to
any value.

## Timing

Each `cosign_sign` and `cosign_attest` operation logs one line at info level
that splits its time between the services it calls. Set `TF_LOG=info` or
`TF_LOG_PROVIDER=info` to see it. It looks like this:

```
[INFO]  provider.terraform-provider-cosign: cosign_attest phase timings: image=... total_ms=2210 rekor_rate_limit_wait_ms=0 rekor_rate_limit_wait_calls=1 rekor_v1_ms=5400 rekor_v1_calls=3 registry_read_ms=310 registry_read_calls=2 registry_write_ms=620 registry_write_calls=4
```

`total_ms` is the wall time of the operation. Every phase that ran has a
`<phase>_ms` and a `<phase>_calls` field:

| Phase | What it covers |
|---|---|
| `oidc_token` | Fetching the ID token to sign with. |
| `fulcio` | One certificate request. Certificates are cached, so most operations have none. |
| `fulcio_wait` | Time blocked on a certificate request another operation already has in flight. |
| `sct_verify` | Checking the certificate's SCT on the legacy path. The first call may load keys from TUF. |
| `rekor_rate_limit_wait` | Time blocked on the provider's own Rekor rate limiter. |
| `rekor_v1`, `rekor_v2` | One transparency log upload, including retries. |
| `timestamp` | One timestamp authority request (bundle format). |
| `registry_auth` | One registry ping or token exchange. |
| `registry_read` | One GET or HEAD against the registry. |
| `registry_write` | One POST, PUT, PATCH or DELETE against the registry. |

Calls that run at the same time each count in full, so the phases can add up to
more than `total_ms`. Time outside every phase is local work such as signing
and hashing.
