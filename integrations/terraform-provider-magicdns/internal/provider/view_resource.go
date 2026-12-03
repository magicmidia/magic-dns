package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type viewResource struct{ withClient }

func newViewResource() resource.Resource { return &viewResource{} }

type viewModel struct {
	ID         types.String `tfsdk:"id"`
	Name       types.String `tfsdk:"name"`
	MatchCIDRs types.List   `tfsdk:"match_cidrs"`
	Priority   types.Int64  `tfsdk:"priority"`
}

func (r *viewResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_view"
}

func (r *viewResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Split-horizon view (/api/v1/views, docs/14 §1). Needs global zones.manage.",
		Attributes: map[string]schema.Attribute{
			"id":   schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"name": schema.StringAttribute{Required: true, Description: "[a-z0-9][a-z0-9_-]{0,79}."},
			"match_cidrs": schema.ListAttribute{ElementType: types.StringType, Required: true,
				Description: "Client networks (IPv4/IPv6 CIDR, at least one)."},
			"priority": schema.Int64Attribute{Optional: true, Computed: true, Description: "0–65535, lower is evaluated first (default 100).",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()}},
		},
	}
}

func (r *viewResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp) // ULID or name
}

func viewBody(ctx context.Context, m *viewModel) map[string]any {
	body := map[string]any{"name": m.Name.ValueString(), "match_cidrs": listStrings(ctx, m.MatchCIDRs)}
	if known(m.Priority) {
		body["priority"] = m.Priority.ValueInt64()
	}
	return body
}

func (r *viewResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan viewModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, _, err := send[View](ctx, r.client, "POST", "/views", viewBody(ctx, &plan))
	if err != nil {
		apiErr(&resp.Diagnostics, "create view", err)
		return
	}
	r.store(ctx, v, &plan, resp.Private, &resp.State, &resp.Diagnostics)
}

func (r *viewResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan viewModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, _, err := send[View](ctx, r.client, "PUT", "/views/"+seg(plan.ID.ValueString()), viewBody(ctx, &plan))
	if err != nil {
		apiErr(&resp.Diagnostics, "update view", err)
		return
	}
	r.store(ctx, v, &plan, resp.Private, &resp.State, &resp.Diagnostics)
}

func (r *viewResource) store(ctx context.Context, v View, m *viewModel, priv privateData, st stateSetter, diags *diagnostics) {
	snap, d := saveSnapshot(ctx, priv, map[string]any{"match_cidrs": nz(v.MatchCIDRs)})
	diags.Append(d...)
	viewToModel(v, m, snap)
	diags.Append(st.Set(ctx, m)...)
}

func (r *viewResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state viewModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	v, err := get[View](ctx, r.client, "/views/"+seg(state.ID.ValueString()), nil)
	if isNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		apiErr(&resp.Diagnostics, "read view", err)
		return
	}
	viewToModel(v, &state, loadSnapshot(ctx, req.Private))
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *viewResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state viewModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if _, _, err := send[any](ctx, r.client, "DELETE", "/views/"+seg(state.ID.ValueString()), nil); err != nil && !isNotFound(err) {
		apiErr(&resp.Diagnostics, "delete view", err)
	}
}

func viewToModel(v View, m *viewModel, snap snapshot) {
	m.ID = types.StringValue(v.ID)
	m.Name = types.StringValue(v.Name)
	m.MatchCIDRs = snap.list("match_cidrs", v.MatchCIDRs, m.MatchCIDRs)
	m.Priority = types.Int64Value(v.Priority)
}
