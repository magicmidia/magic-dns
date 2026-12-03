package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type apiTokenResource struct{ withClient }

func newAPITokenResource() resource.Resource { return &apiTokenResource{} }

type apiTokenModel struct {
	ID            types.String `tfsdk:"id"`
	Name          types.String `tfsdk:"name"`
	Abilities     types.Set    `tfsdk:"abilities"`
	ZoneIDs       types.Set    `tfsdk:"zone_ids"`
	ExpiresInDays types.Int64  `tfsdk:"expires_in_days"`
	ExpiresAt     types.String `tfsdk:"expires_at"`
	Token         types.String `tfsdk:"token"`
}

func (r *apiTokenResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_api_token"
}

func (r *apiTokenResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	keep := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	resp.Schema = schema.Schema{
		Description: "API token of the provider's own account (/api/v1/tokens, docs/08). Tokens cannot change: " +
			"any change creates a new token and revokes the old one. Not importable: the secret is shown only once.",
		Attributes: map[string]schema.Attribute{
			"id":   schema.StringAttribute{Computed: true, PlanModifiers: keep},
			"name": schema.StringAttribute{Required: true, PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"abilities": schema.SetAttribute{ElementType: types.StringType, Required: true,
				Description:   "zones:read, records:write… (docs/08); never more than the provider token holds.",
				PlanModifiers: []planmodifier.Set{setplanmodifier.RequiresReplace()}},
			"zone_ids": schema.SetAttribute{ElementType: types.StringType, Optional: true,
				Description:   "Zone ULIDs the token is restricted to; null = every zone the account reaches.",
				PlanModifiers: []planmodifier.Set{setplanmodifier.RequiresReplace()}},
			"expires_in_days": schema.Int64Attribute{Optional: true, Description: "1–3650; null = no expiry (capped by the provider token's).",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.RequiresReplace()}},
			"expires_at": schema.StringAttribute{Computed: true, PlanModifiers: keep},
			"token": schema.StringAttribute{Computed: true, Sensitive: true, PlanModifiers: keep,
				Description: "Plain-text token, returned by the API only on creation."},
		},
	}
}

func (r *apiTokenResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan apiTokenModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body := map[string]any{"name": plan.Name.ValueString(), "abilities": setStrings(ctx, plan.Abilities)}
	if known(plan.ZoneIDs) {
		body["zone_ids"] = setStrings(ctx, plan.ZoneIDs)
	}
	if known(plan.ExpiresInDays) {
		body["expires_in_days"] = plan.ExpiresInDays.ValueInt64()
	}
	// The secret comes beside `data`, not inside it.
	var out struct {
		Data  APIToken `json:"data"`
		Token string   `json:"token"`
	}
	if err := r.client.do(ctx, "POST", "/tokens", nil, body, &out); err != nil {
		apiErr(&resp.Diagnostics, "create API token", err)
		return
	}
	plan.Token = types.StringValue(out.Token)
	tokenToModel(ctx, out.Data, &plan)
	resp.Diagnostics.Append(resp.State.Set(ctx, &plan)...)
}

func (r *apiTokenResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state apiTokenModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	// API v1 has no GET /tokens/{token}: list the account's tokens.
	list, err := get[[]APIToken](ctx, r.client, "/tokens", nil)
	if err != nil {
		apiErr(&resp.Diagnostics, "read API tokens", err)
		return
	}
	for _, t := range list {
		if t.ID == state.ID.ValueString() {
			tokenToModel(ctx, t, &state)
			resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
			return
		}
	}
	resp.State.RemoveResource(ctx)
}

// Update is never planned: every configurable attribute requires replacement.
func (r *apiTokenResource) Update(_ context.Context, _ resource.UpdateRequest, resp *resource.UpdateResponse) {
	resp.Diagnostics.AddError("MagicDNS: update API token", "API tokens cannot change; every attribute forces a new token.")
}

func (r *apiTokenResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state apiTokenModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if _, _, err := send[any](ctx, r.client, "DELETE", "/tokens/"+seg(state.ID.ValueString()), nil); err != nil && !isNotFound(err) {
		apiErr(&resp.Diagnostics, "revoke API token", err)
	}
}

func tokenToModel(ctx context.Context, t APIToken, m *apiTokenModel) {
	m.ID = types.StringValue(t.ID)
	m.Name = types.StringValue(t.Name)
	m.Abilities, _ = types.SetValueFrom(ctx, types.StringType, nz(t.Abilities))
	m.ZoneIDs = types.SetNull(types.StringType)
	if t.ZoneIDs != nil {
		m.ZoneIDs, _ = types.SetValueFrom(ctx, types.StringType, t.ZoneIDs)
	}
	m.ExpiresAt = ptrStr(t.ExpiresAt)
}
