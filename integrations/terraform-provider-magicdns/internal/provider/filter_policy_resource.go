package provider

import (
	"context"
	"encoding/json"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type filterPolicyResource struct{ withClient }

func newFilterPolicyResource() resource.Resource { return &filterPolicyResource{} }

type policyModel struct {
	ID                types.String `tfsdk:"id"`
	Name              types.String `tfsdk:"name"`
	Priority          types.Int64  `tfsdk:"priority"`
	TargetCIDRsV4     types.List   `tfsdk:"target_cidrs_v4"`
	TargetCIDRsV6     types.List   `tfsdk:"target_cidrs_v6"`
	TargetMACs        types.List   `tfsdk:"target_macs"`
	TargetClientIDs   types.List   `tfsdk:"target_client_ids"`
	BlockMode         types.String `tfsdk:"block_mode"`
	CustomBlockIPv4   types.String `tfsdk:"custom_block_ipv4"`
	CustomBlockIPv6   types.String `tfsdk:"custom_block_ipv6"`
	SafeSearchEnabled types.Bool   `tfsdk:"safe_search_enabled"`
	BlockedServices   types.List   `tfsdk:"blocked_services"`
	BlocklistIDs      types.List   `tfsdk:"blocklist_ids"`
	Schedule          types.String `tfsdk:"schedule"`
	Enabled           types.Bool   `tfsdk:"enabled"`
	LogMode           types.String `tfsdk:"log_mode"`
}

// policyLists are the list attributes the API normalizes (CIDRs, MACs, IDs); see snapshot.
var policyLists = []string{"target_cidrs_v4", "target_cidrs_v6", "target_macs", "target_client_ids", "blocked_services", "blocklist_ids"}

func (r *filterPolicyResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_filter_policy"
}

func (r *filterPolicyResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	attrs := map[string]schema.Attribute{
		"id":   schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
		"name": schema.StringAttribute{Required: true},
		"priority": schema.Int64Attribute{Optional: true, Computed: true, Description: "Evaluation order (default: after the last policy).",
			PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()}},
		"block_mode": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("zero_ip"),
			Description: "zero_ip, nxdomain, refused, custom_ip… (docs/10)."},
		"custom_block_ipv4":   schema.StringAttribute{Optional: true, Description: "Only with block_mode = custom_ip."},
		"custom_block_ipv6":   schema.StringAttribute{Optional: true, Description: "Only with block_mode = custom_ip."},
		"safe_search_enabled": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false)},
		"schedule": schema.StringAttribute{Optional: true,
			Description: `JSON {timezone, days: {mon: [["08:00","18:00"]], …}}; null = always active. Use jsonencode().`},
		"enabled":  schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(true)},
		"log_mode": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("full"), Description: "full, truncate or none."},
	}
	empty := listdefault.StaticValue(types.ListValueMust(types.StringType, []attr.Value{}))
	for _, name := range policyLists {
		attrs[name] = schema.ListAttribute{ElementType: types.StringType, Optional: true, Computed: true, Default: empty}
	}
	resp.Schema = schema.Schema{Description: "Filtering policy (/api/v1/filtering/policies, docs/10).", Attributes: attrs}
}

func (r *filterPolicyResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

func (m *policyModel) lists() []*types.List {
	return []*types.List{&m.TargetCIDRsV4, &m.TargetCIDRsV6, &m.TargetMACs, &m.TargetClientIDs, &m.BlockedServices, &m.BlocklistIDs}
}

func (p *Policy) lists() [][]string {
	return [][]string{p.TargetCIDRsV4, p.TargetCIDRsV6, p.TargetMACs, p.TargetClientIDs, p.BlockedServices, p.BlocklistIDs}
}

func policyBody(ctx context.Context, m *policyModel) (Policy, error) {
	l := m.lists()
	p := Policy{
		Name:          m.Name.ValueString(),
		TargetCIDRsV4: listStrings(ctx, *l[0]), TargetCIDRsV6: listStrings(ctx, *l[1]), TargetMACs: listStrings(ctx, *l[2]),
		TargetClientIDs: listStrings(ctx, *l[3]), BlockedServices: listStrings(ctx, *l[4]), BlocklistIDs: listStrings(ctx, *l[5]),
		BlockMode: m.BlockMode.ValueString(), CustomBlockIPv4: strPtr(m.CustomBlockIPv4), CustomBlockIPv6: strPtr(m.CustomBlockIPv6),
		SafeSearchEnabled: m.SafeSearchEnabled.ValueBool(), Enabled: m.Enabled.ValueBool(), LogMode: m.LogMode.ValueString(),
		Schedule: json.RawMessage("null"),
	}
	if known(m.Priority) {
		v := m.Priority.ValueInt64()
		p.Priority = &v
	}
	if known(m.Schedule) {
		if !json.Valid([]byte(m.Schedule.ValueString())) {
			return p, &apiError{Message: "schedule is not valid JSON"}
		}
		p.Schedule = json.RawMessage(m.Schedule.ValueString())
	}
	return p, nil
}

func (r *filterPolicyResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	r.write(ctx, "POST", req.Plan.Get, resp.Private, &resp.State, &resp.Diagnostics)
}

func (r *filterPolicyResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	r.write(ctx, "PUT", req.Plan.Get, resp.Private, &resp.State, &resp.Diagnostics)
}

func (r *filterPolicyResource) write(ctx context.Context, method string, plan func(context.Context, any) diagnostics,
	priv privateData, st stateSetter, diags *diagnostics) {
	var m policyModel
	diags.Append(plan(ctx, &m)...)
	if diags.HasError() {
		return
	}
	body, err := policyBody(ctx, &m)
	if err != nil {
		diags.AddAttributeError(path.Root("schedule"), "Invalid schedule", err.Error())
		return
	}
	u := "/filtering/policies"
	if method == "PUT" {
		u += "/" + seg(m.ID.ValueString())
	}
	p, _, err := send[Policy](ctx, r.client, method, u, body)
	if err != nil {
		apiErr(diags, "save filter policy", err)
		return
	}
	snap, d := saveSnapshot(ctx, priv, policySnapshot(&p))
	diags.Append(d...)
	policyToModel(&p, &m, snap)
	diags.Append(st.Set(ctx, &m)...)
}

func (r *filterPolicyResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	p, err := get[Policy](ctx, r.client, "/filtering/policies/"+seg(state.ID.ValueString()), nil)
	if isNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		apiErr(&resp.Diagnostics, "read filter policy", err)
		return
	}
	policyToModel(&p, &state, loadSnapshot(ctx, req.Private))
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *filterPolicyResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state policyModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	if _, _, err := send[any](ctx, r.client, "DELETE", "/filtering/policies/"+seg(state.ID.ValueString()), nil); err != nil && !isNotFound(err) {
		apiErr(&resp.Diagnostics, "delete filter policy", err)
	}
}

// canonicalJSON re-encodes JSON with sorted keys; "" for null.
func canonicalJSON(raw json.RawMessage) string {
	var v any
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil || v == nil {
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func policySnapshot(p *Policy) map[string]any {
	s := map[string]any{"schedule": canonicalJSON(p.Schedule)}
	for i, l := range p.lists() {
		s[policyLists[i]] = nz(l)
	}
	return s
}

func policyToModel(p *Policy, m *policyModel, snap snapshot) {
	m.ID = types.StringValue(p.ID)
	m.Name = types.StringValue(p.Name)
	if p.Priority != nil {
		m.Priority = types.Int64Value(*p.Priority)
	}
	for i, l := range p.lists() {
		*m.lists()[i] = snap.list(policyLists[i], l, *m.lists()[i])
	}
	m.BlockMode = types.StringValue(p.BlockMode)
	m.CustomBlockIPv4 = ptrStr(p.CustomBlockIPv4)
	m.CustomBlockIPv6 = ptrStr(p.CustomBlockIPv6)
	m.SafeSearchEnabled = types.BoolValue(p.SafeSearchEnabled)
	if sched := canonicalJSON(p.Schedule); sched == "" {
		m.Schedule = types.StringNull()
	} else if !known(m.Schedule) || canonicalJSON(json.RawMessage(m.Schedule.ValueString())) != sched {
		m.Schedule = snap.str("schedule", sched, m.Schedule)
	}
	m.Enabled = types.BoolValue(p.Enabled)
	m.LogMode = types.StringValue(p.LogMode)
}
