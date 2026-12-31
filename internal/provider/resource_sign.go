package provider

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant"
	"github.com/chainguard-dev/terraform-provider-cosign/pkg/private/secant/phase"
	"github.com/chainguard-dev/terraform-provider-oci/pkg/validators"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/mapplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-log/tflog"
)

var (
	_ resource.Resource                = &SignResource{}
	_ resource.ResourceWithImportState = &SignResource{}
)

func NewSignResource() resource.Resource {
	return &SignResource{}
}

type SignResource struct {
	popts *ProviderOpts
}

type SignResourceModel struct {
	Id              types.String `tfsdk:"id"`
	Image           types.String `tfsdk:"image"`
	Conflict        types.String `tfsdk:"conflict"`
	SignedRef       types.String `tfsdk:"signed_ref"`
	FulcioURL       types.String `tfsdk:"fulcio_url"`
	RekorURL        types.String `tfsdk:"rekor_url"`
	SignatureFormat types.String `tfsdk:"signature_format"`
	Annotations     types.Map    `tfsdk:"annotations"`
}

func (r *SignResource) Metadata(ctx context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_sign"
}

func (r *SignResource) Schema(ctx context.Context, req resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "This signs the provided image digest with cosign.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed:            true,
				MarkdownDescription: "The immutable digest this resource signs.",
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.UseStateForUnknown(),
				},
			},
			"image": schema.StringAttribute{
				MarkdownDescription: "The digest of the container image to sign.",
				Optional:            false,
				Required:            true,
				Validators:          []validator.String{validators.DigestValidator{}},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"conflict": schema.StringAttribute{
				MarkdownDescription: "How to handle conflicting signature values",
				Computed:            true,
				Optional:            true,
				Required:            false,
				Default:             stringdefault.StaticString("SKIPSAME"),
				Validators:          []validator.String{ConflictValidator{}},
				PlanModifiers: []planmodifier.String{
					stringplanmodifier.RequiresReplace(),
				},
			},
			"signed_ref": schema.StringAttribute{
				MarkdownDescription: "This always matches the input digest, but is a convenience for composition.",
				Computed:            true,
			},
			"fulcio_url": schema.StringAttribute{
				MarkdownDescription: "Address of sigstore PKI server (default https://fulcio.sigstore.dev). For 'bundle' signing, a non-default fulcio_url or rekor_url signs against Fulcio and Rekor v1 at these addresses instead of the TUF-configured endpoints (the trusted root still comes from TUF), and cannot be combined with the provider's use_rekor_v2.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(defaultFulcioURL),
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"rekor_url": schema.StringAttribute{
				MarkdownDescription: "Address of rekor transparency log server (default https://rekor.sigstore.dev). See fulcio_url for how it applies to 'bundle' signing.",
				Optional:            true,
				Computed:            true,
				Default:             stringdefault.StaticString(defaultRekorURL),
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"signature_format": schema.StringAttribute{
				MarkdownDescription: "The signature format to use. Overrides the provider default. Valid values are 'legacy', 'bundle', or 'both'.",
				Optional:            true,
				Validators:          []validator.String{SignatureFormatValidator{}},
				PlanModifiers:       []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"annotations": schema.MapAttribute{
				MarkdownDescription: "Annotations to include in the signed payload, like the `-a key=value` flag of `cosign sign`. For 'legacy' signatures they are the payload's optional properties, which `cosign verify -a` checks; for 'bundle' signatures they are the annotations of the signed statement's subject. Changing them signs the image again.",
				ElementType:         types.StringType,
				Optional:            true,
				Validators:          []validator.Map{AnnotationsValidator{}},
				PlanModifiers:       []planmodifier.Map{mapplanmodifier.RequiresReplace()},
			},
		},
	}
}

func (r *SignResource) Configure(ctx context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	// Prevent panic if the provider has not been configured.
	if req.ProviderData == nil {
		return
	}

	popts, ok := req.ProviderData.(*ProviderOpts)
	if !ok || popts == nil {
		resp.Diagnostics.AddError("Unexpected provider configuration", "Expected *ProviderOpts, got invalid provider data")
		return
	}
	r.popts = popts
}

func (r *SignResource) doSign(ctx context.Context, data *SignResourceModel) (string, error, error) {
	digest, err := name.NewDigest(data.Image.ValueString())
	if err != nil {
		return "", nil, errors.New("unable to parse image digest")
	}

	if os.Getenv(tfCosignDisableEnvVar) != "" {
		return digest.String(), fmt.Errorf("%s is set, skipping signing", tfCosignDisableEnvVar), nil
	}
	if !r.popts.oidc.Enabled(ctx) {
		return digest.String(), errors.New("no ambient credentials are available to sign with, skipping signing"), nil
	}

	ctx, rec := phase.NewContext(ctx)
	defer logPhases(ctx, "cosign_sign", digest.String(), time.Now(), rec)

	ctx, cancel := context.WithTimeout(ctx, r.popts.timeout)
	defer cancel()

	annotations, err := signAnnotations(data.Annotations)
	if err != nil {
		return "", nil, err
	}

	sigFmt := r.popts.defaultSignatureFormat
	if !data.SignatureFormat.IsNull() && !data.SignatureFormat.IsUnknown() {
		sigFmt = data.SignatureFormat.ValueString()
	}

	if err := validateBundleURLs(sigFmt, data.FulcioURL.ValueString(), data.RekorURL.ValueString(), r.popts.useRekorV2); err != nil {
		return "", nil, err
	}

	if shouldPerformLegacy(sigFmt) {
		sv, err := r.popts.signerVerifier(data.FulcioURL.ValueString())
		if err != nil {
			return "", nil, fmt.Errorf("creating signer: %w", err)
		}
		rekorClient, err := r.popts.rekorClient(data.RekorURL.ValueString())
		if err != nil {
			return "", nil, fmt.Errorf("creating rekor client: %w", err)
		}
		if err := secant.Sign(ctx, data.Conflict.ValueString(), annotations, sv, rekorClient, []name.Digest{digest}, r.popts.withContext(ctx)); err != nil {
			return "", nil, fmt.Errorf("unable to sign image %q: %w", digest.String(), err)
		}
	}
	if shouldPerformBundle(sigFmt) {
		bundleSigner, err := r.popts.getBundleSigner(data.FulcioURL.ValueString(), data.RekorURL.ValueString())
		if err != nil {
			return "", nil, fmt.Errorf("loading bundle signer: %w", err)
		}
		if err := secant.SignBundle(ctx, data.Conflict.ValueString(), annotations, bundleSigner, []name.Digest{digest}, r.popts.withContext(ctx)); err != nil {
			return "", nil, fmt.Errorf("unable to sign image %q (bundle): %w", digest.String(), err)
		}
	}
	return digest.String(), nil, nil
}

// signAnnotations converts the annotations attribute into the annotations
// the signers put in the signed payload. It returns nil when there are none,
// rather than an empty map: an empty map changes the legacy payload's
// optional properties from null to {}, so SKIPSAME would no longer match
// signatures written without annotations.
func signAnnotations(m types.Map) (map[string]any, error) {
	if m.IsNull() || m.IsUnknown() || len(m.Elements()) == 0 {
		return nil, nil
	}
	annotations := make(map[string]any, len(m.Elements()))
	for k, v := range m.Elements() {
		s, ok := v.(types.String)
		if !ok {
			return nil, fmt.Errorf("annotation %q: expected a string, got %T", k, v)
		}
		if s.IsNull() || s.IsUnknown() {
			return nil, fmt.Errorf("annotation %q must have a known, non-null value", k)
		}
		annotations[k] = s.ValueString()
	}
	return annotations, nil
}

func (r *SignResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var data *SignResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	digest, warning, err := r.doSign(ctx, data)
	if err != nil {
		resp.Diagnostics.AddError("Error signing image", err.Error())
		return
	} else if warning != nil && os.Getenv(tfCosignDisableEnvVar) == "" {
		resp.Diagnostics.AddWarning("Signing skipped", warning.Error())
	}

	data.Id = types.StringValue(digest)
	data.SignedRef = types.StringValue(digest)

	tflog.Trace(ctx, "created a resource")
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *SignResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var data *SignResourceModel
	resp.Diagnostics.Append(req.State.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	// On import, image may not be set — derive it from id.
	image := data.Image.ValueString()
	if image == "" {
		image = data.Id.ValueString()
	}
	digest, err := name.NewDigest(image)
	if err != nil {
		resp.Diagnostics.AddError("Invalid image digest", fmt.Sprintf("Unable to parse image digest: %v", err))
		return
	}
	data.Image = types.StringValue(digest.String())
	data.Id = types.StringValue(digest.String())
	data.SignedRef = types.StringValue(digest.String())

	// TODO(mattmoor): should we check that the signature didn't disappear?

	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *SignResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var data *SignResourceModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}

	digest, warning, err := r.doSign(ctx, data)
	if err != nil {
		resp.Diagnostics.AddError("Error signing image", err.Error())
		return
	} else if warning != nil && os.Getenv(tfCosignDisableEnvVar) == "" {
		resp.Diagnostics.AddWarning("Signing skipped", warning.Error())
	}

	data.Id = types.StringValue(digest)
	data.SignedRef = types.StringValue(digest)

	tflog.Trace(ctx, "updated a resource")
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}

func (r *SignResource) Delete(_ context.Context, _ resource.DeleteRequest, _ *resource.DeleteResponse) {
}

func (r *SignResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// AnnotationsValidator is a map validator that checks that no annotation has
// a null value, which the signed payload cannot represent.
type AnnotationsValidator struct{}

var _ validator.Map = AnnotationsValidator{}

func (v AnnotationsValidator) Description(context.Context) string {
	return "annotation values must not be null"
}

func (v AnnotationsValidator) MarkdownDescription(ctx context.Context) string {
	return v.Description(ctx)
}

func (v AnnotationsValidator) ValidateMap(ctx context.Context, req validator.MapRequest, resp *validator.MapResponse) {
	if req.ConfigValue.IsNull() || req.ConfigValue.IsUnknown() {
		return
	}
	for k, val := range req.ConfigValue.Elements() {
		if val.IsNull() {
			resp.Diagnostics.AddAttributeError(req.Path.AtMapKey(k), "error validating annotations", v.Description(ctx))
		}
	}
}
