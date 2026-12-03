package provider

import (
	"context"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/listplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/setplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type zoneResource struct{ withClient }

func newZoneResource() resource.Resource { return &zoneResource{} }

type zoneModel struct {
	ID            types.String `tfsdk:"id"`
	Name          types.String `tfsdk:"name"`
	Type          types.String `tfsdk:"type"`
	View          types.String `tfsdk:"view"`
	SOAPrimaryNS  types.String `tfsdk:"soa_primary_ns"`
	SOAAdminEmail types.String `tfsdk:"soa_admin_email"`
	SOARefresh    types.Int64  `tfsdk:"soa_refresh"`
	SOARetry      types.Int64  `tfsdk:"soa_retry"`
	SOAExpire     types.Int64  `tfsdk:"soa_expire"`
	SOAMinimum    types.Int64  `tfsdk:"soa_minimum"`
	Forwarders    types.List   `tfsdk:"forwarders"`
	Masters       types.List   `tfsdk:"masters"`
	ClusterIDs    types.Set    `tfsdk:"cluster_ids"`
	DNSSEC        types.Bool   `tfsdk:"dnssec"`
	Serial        types.Int64  `tfsdk:"serial"`
	DS            types.List   `tfsdk:"ds"`
}

func (r *zoneResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_zone"
}

func (r *zoneResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	keepStr := []planmodifier.String{stringplanmodifier.UseStateForUnknown()}
	keepInt := []planmodifier.Int64{int64planmodifier.UseStateForUnknown()}
	keepList := []planmodifier.List{listplanmodifier.UseStateForUnknown()}
	replace := []planmodifier.String{stringplanmodifier.RequiresReplace()}
	resp.Schema = schema.Schema{
		Description: "DNS zone (POST/GET/PUT/DELETE /api/v1/zones).",
		Attributes: map[string]schema.Attribute{
			"id":   schema.StringAttribute{Computed: true, Description: "Zone ULID.", PlanModifiers: keepStr},
			"name": schema.StringAttribute{Required: true, Description: "Zone name (FQDN; trailing dot optional).", PlanModifiers: replace},
			"type": schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString("native"),
				Description: "native, forward, stub or slave.", PlanModifiers: replace},
			"view": schema.StringAttribute{Optional: true, Computed: true, Description: "Split-horizon view (name or ULID; default: default). Fixed after creation.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown(), stringplanmodifier.RequiresReplace()}},
			"soa_primary_ns":  schema.StringAttribute{Optional: true, Computed: true, Description: "SOA MNAME (native zones).", PlanModifiers: keepStr},
			"soa_admin_email": schema.StringAttribute{Optional: true, Computed: true, Description: "SOA RNAME as e-mail (native zones).", PlanModifiers: keepStr},
			"soa_refresh":     schema.Int64Attribute{Optional: true, Computed: true, PlanModifiers: keepInt},
			"soa_retry":       schema.Int64Attribute{Optional: true, Computed: true, PlanModifiers: keepInt},
			"soa_expire":      schema.Int64Attribute{Optional: true, Computed: true, PlanModifiers: keepInt},
			"soa_minimum":     schema.Int64Attribute{Optional: true, Computed: true, PlanModifiers: keepInt},
			"forwarders": schema.ListAttribute{ElementType: types.StringType, Optional: true, Computed: true,
				Description: "Destinations of forward zones (docs/09).", PlanModifiers: keepList},
			"masters": schema.ListAttribute{ElementType: types.StringType, Optional: true, Computed: true,
				Description: "Primaries of stub/slave zones (IP[:port]).", PlanModifiers: keepList},
			"cluster_ids": schema.SetAttribute{ElementType: types.StringType, Optional: true, Computed: true,
				Description:   "Clusters that serve the zone (empty = all). Needs a panel with Onda 12 (v0.13.0).",
				PlanModifiers: []planmodifier.Set{setplanmodifier.UseStateForUnknown()}},
			"dnssec": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				Description: "Sign the zone (native zones; default algorithm)."},
			"serial": schema.Int64Attribute{Computed: true, Description: "Current SOA serial."},
			"ds":     schema.ListAttribute{ElementType: types.StringType, Computed: true, Description: "DS records to publish in the parent zone."},
		},
	}
}

func (r *zoneResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	// ULID or zone name: GET /zones/{zone} accepts both, Read stores the ULID.
	resource.ImportStatePassthroughID(ctx, path.Root("id"), req, resp)
}

// updateBody is PUT /zones/{zone} (docs/16 C16): only what changed is sent.
func zoneUpdateBody(ctx context.Context, plan, state *zoneModel) map[string]any {
	body := map[string]any{}
	str := func(key string, p, s types.String) {
		if known(p) && (state == nil || !p.Equal(s)) {
			body[key] = p.ValueString()
		}
	}
	num := func(key string, p, s types.Int64) {
		if known(p) && (state == nil || !p.Equal(s)) {
			body[key] = p.ValueInt64()
		}
	}
	if state != nil { // on create these went in the POST
		str("soa_primary_ns", plan.SOAPrimaryNS, state.SOAPrimaryNS)
		str("soa_admin_email", plan.SOAAdminEmail, state.SOAAdminEmail)
		if known(plan.Forwarders) && !plan.Forwarders.Equal(state.Forwarders) {
			body["forwarders"] = listStrings(ctx, plan.Forwarders)
		}
		if known(plan.Masters) && !plan.Masters.Equal(state.Masters) {
			body["masters"] = listStrings(ctx, plan.Masters)
		}
		if known(plan.ClusterIDs) && !plan.ClusterIDs.Equal(state.ClusterIDs) {
			body["cluster_ids"] = setStrings(ctx, plan.ClusterIDs)
		}
	}
	var s zoneModel
	if state != nil {
		s = *state
	}
	num("soa_refresh", plan.SOARefresh, s.SOARefresh)
	num("soa_retry", plan.SOARetry, s.SOARetry)
	num("soa_expire", plan.SOAExpire, s.SOAExpire)
	num("soa_minimum", plan.SOAMinimum, s.SOAMinimum)
	return body
}

func (r *zoneResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan zoneModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	body := map[string]any{"name": plan.Name.ValueString(), "type": plan.Type.ValueString()}
	if known(plan.View) {
		body["view"] = plan.View.ValueString()
	}
	if known(plan.SOAPrimaryNS) {
		body["soa_primary_ns"] = plan.SOAPrimaryNS.ValueString()
	}
	if known(plan.SOAAdminEmail) {
		body["soa_admin_email"] = plan.SOAAdminEmail.ValueString()
	}
	if known(plan.Forwarders) {
		body["forwarders"] = listStrings(ctx, plan.Forwarders)
	}
	if known(plan.Masters) {
		body["masters"] = listStrings(ctx, plan.Masters)
	}
	if ids := setStrings(ctx, plan.ClusterIDs); len(ids) > 0 {
		body["cluster_ids"] = ids
	}
	z, _, err := send[Zone](ctx, r.client, "POST", "/zones", body)
	if err != nil {
		apiErr(&resp.Diagnostics, "create zone", err)
		return
	}
	// Save the ID first: a failure below leaves a tainted zone in state instead of an orphan.
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), z.ID)...)
	r.apply(ctx, z.ID, &plan, nil, resp.Private, &resp.State, &resp.Diagnostics)
}

func (r *zoneResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state zoneModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	r.apply(ctx, state.ID.ValueString(), &plan, &state, resp.Private, &resp.State, &resp.Diagnostics)
}

// apply sends the PUT and the DNSSEC toggle when needed, then stores the zone as the API returns it.
func (r *zoneResource) apply(ctx context.Context, id string, plan, state *zoneModel, priv privateData, st stateSetter, diags *diagnostics) {
	if body := zoneUpdateBody(ctx, plan, state); len(body) > 0 {
		if _, _, err := send[Zone](ctx, r.client, "PUT", "/zones/"+seg(id), body); err != nil {
			apiErr(diags, "update zone", err)
			return
		}
	}
	if known(plan.DNSSEC) && (state == nil && plan.DNSSEC.ValueBool() || state != nil && !plan.DNSSEC.Equal(state.DNSSEC)) {
		if _, _, err := send[Zone](ctx, r.client, "POST", "/zones/"+seg(id)+"/dnssec", map[string]any{"enabled": plan.DNSSEC.ValueBool()}); err != nil {
			apiErr(diags, "toggle DNSSEC", err)
			return
		}
	}
	z, err := get[Zone](ctx, r.client, "/zones/"+seg(id), nil)
	if err != nil {
		apiErr(diags, "read zone", err)
		return
	}
	snap, d := saveSnapshot(ctx, priv, zoneSnapshot(z))
	diags.Append(d...)
	zoneToModel(z, plan, snap)
	diags.Append(st.Set(ctx, plan)...)
}

func (r *zoneResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state zoneModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	z, err := get[Zone](ctx, r.client, "/zones/"+seg(state.ID.ValueString()), nil)
	if isNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		apiErr(&resp.Diagnostics, "read zone", err)
		return
	}
	zoneToModel(z, &state, loadSnapshot(ctx, req.Private))
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *zoneResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state zoneModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	_, warnings, err := send[any](ctx, r.client, "DELETE", "/zones/"+seg(state.ID.ValueString()), nil)
	if err != nil && !isNotFound(err) {
		apiErr(&resp.Diagnostics, "delete zone", err)
		return
	}
	warn(&resp.Diagnostics, warnings)
}

// The API returns masters of stub/slave zones in `forwarders` (docs/08).
func zoneDestinations(z Zone) (forwarders, masters []string) {
	switch z.Type {
	case "forward":
		return nz(z.Forwarders), []string{}
	case "stub", "slave":
		return []string{}, nz(z.Forwarders)
	}
	return []string{}, []string{}
}

func zoneSnapshot(z Zone) map[string]any {
	fwd, masters := zoneDestinations(z)
	return map[string]any{"soa_primary_ns": z.SOA.PrimaryNS, "soa_admin_email": z.SOA.AdminEmail, "forwarders": fwd, "masters": masters}
}

func zoneToModel(z Zone, m *zoneModel, snap snapshot) {
	m.ID = types.StringValue(z.ID)
	if !known(m.Name) || !sameFQDN(m.Name.ValueString(), z.Name) {
		m.Name = types.StringValue(z.Name)
	}
	m.Type = types.StringValue(z.Type)
	if !known(m.View) || (m.View.ValueString() != z.View && m.View.ValueString() != z.ViewID) {
		m.View = types.StringValue(z.View)
	}
	m.SOAPrimaryNS = snap.str("soa_primary_ns", z.SOA.PrimaryNS, m.SOAPrimaryNS)
	m.SOAAdminEmail = snap.str("soa_admin_email", z.SOA.AdminEmail, m.SOAAdminEmail)
	m.SOARefresh = types.Int64Value(z.SOA.Refresh)
	m.SOARetry = types.Int64Value(z.SOA.Retry)
	m.SOAExpire = types.Int64Value(z.SOA.Expire)
	m.SOAMinimum = types.Int64Value(z.SOA.Minimum)
	fwd, masters := zoneDestinations(z)
	m.Forwarders = snap.list("forwarders", fwd, m.Forwarders)
	m.Masters = snap.list("masters", masters, m.Masters)
	if z.ClusterIDs != nil || !known(m.ClusterIDs) { // panels before Onda 12 do not return cluster_ids
		m.ClusterIDs, _ = types.SetValueFrom(context.Background(), types.StringType, nz(z.ClusterIDs))
	}
	m.DNSSEC = types.BoolValue(z.DNSSEC)
	m.Serial = types.Int64Value(z.Serial)
	m.DS = strList(nz(z.DS))
}
