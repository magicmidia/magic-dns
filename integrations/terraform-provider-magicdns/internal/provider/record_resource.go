package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/int64planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type recordResource struct{ withClient }

func newRecordResource() resource.Resource { return &recordResource{} }

type recordModel struct {
	ID       types.String `tfsdk:"id"`
	Zone     types.String `tfsdk:"zone"`
	Type     types.String `tfsdk:"type"`
	Name     types.String `tfsdk:"name"`
	FQDN     types.String `tfsdk:"fqdn"`
	Content  types.String `tfsdk:"content"`
	TTL      types.Int64  `tfsdk:"ttl"`
	Priority types.Int64  `tfsdk:"priority"`
	Disabled types.Bool   `tfsdk:"disabled"`
	Comment  types.String `tfsdk:"comment"`
}

func (r *recordResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_record"
}

func (r *recordResource) Schema(_ context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Resource record of a zone (/api/v1/zones/{zone}/records).",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{Computed: true, Description: "Record ULID.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
			"zone": schema.StringAttribute{Required: true, Description: "Zone ULID or name.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()}},
			"type":    schema.StringAttribute{Required: true, Description: "A, AAAA, CNAME, MX, TXT, SRV, CAA… (docs/14 §3)."},
			"name":    schema.StringAttribute{Required: true, Description: `Owner: "@", relative ("www") or absolute inside the zone.`},
			"fqdn":    schema.StringAttribute{Computed: true, Description: "Absolute owner name as the API stores it."},
			"content": schema.StringAttribute{Required: true, Description: "Presentation format (docs/14 §3)."},
			"ttl": schema.Int64Attribute{Optional: true, Computed: true, Description: "Seconds (default: panel default TTL).",
				PlanModifiers: []planmodifier.Int64{int64planmodifier.UseStateForUnknown()}},
			"priority": schema.Int64Attribute{Optional: true, Description: "MX and SRV only."},
			"disabled": schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				Description: "Kept but not published."},
			"comment": schema.StringAttribute{Optional: true},
		},
	}
}

// ImportState takes "<zone>/<record ULID>" (zone = ULID or name).
func (r *recordResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	i := strings.LastIndex(req.ID, "/")
	if i <= 0 || i == len(req.ID)-1 {
		resp.Diagnostics.AddError("Invalid import ID", fmt.Sprintf("expected <zone>/<record_id>, got %q", req.ID))
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("zone"), req.ID[:i])...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), req.ID[i+1:])...)
}

func recordBody(m *recordModel) map[string]any {
	body := map[string]any{
		"type":     strings.ToUpper(m.Type.ValueString()),
		"name":     m.Name.ValueString(),
		"content":  m.Content.ValueString(),
		"disabled": m.Disabled.ValueBool(),
		"comment":  strPtr(m.Comment),
	}
	if known(m.TTL) {
		body["ttl"] = m.TTL.ValueInt64()
	}
	if known(m.Priority) {
		body["priority"] = m.Priority.ValueInt64()
	}
	return body
}

func (r *recordResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan recordModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rec, warnings, err := send[Record](ctx, r.client, "POST", "/zones/"+seg(plan.Zone.ValueString())+"/records", recordBody(&plan))
	if err != nil {
		apiErr(&resp.Diagnostics, "create record", err)
		return
	}
	warn(&resp.Diagnostics, warnings)
	r.store(ctx, rec, &plan, resp.Private, &resp.State, &resp.Diagnostics)
}

func (r *recordResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan recordModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rec, warnings, err := send[Record](ctx, r.client, "PUT",
		"/zones/"+seg(plan.Zone.ValueString())+"/records/"+seg(plan.ID.ValueString()), recordBody(&plan))
	if err != nil {
		apiErr(&resp.Diagnostics, "update record", err)
		return
	}
	warn(&resp.Diagnostics, warnings)
	r.store(ctx, rec, &plan, resp.Private, &resp.State, &resp.Diagnostics)
}

func (r *recordResource) store(ctx context.Context, rec Record, m *recordModel, priv privateData, st stateSetter, diags *diagnostics) {
	snap, d := saveSnapshot(ctx, priv, recordSnapshot(rec))
	diags.Append(d...)
	recordToModel(rec, m, snap)
	diags.Append(st.Set(ctx, m)...)
}

func (r *recordResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state recordModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	rec, err := r.client.findRecord(ctx, state.Zone.ValueString(), state.ID.ValueString(), state.Type.ValueString())
	if isNotFound(err) {
		resp.State.RemoveResource(ctx)
		return
	}
	if err != nil {
		apiErr(&resp.Diagnostics, "read record", err)
		return
	}
	recordToModel(rec, &state, loadSnapshot(ctx, req.Private))
	resp.Diagnostics.Append(resp.State.Set(ctx, &state)...)
}

func (r *recordResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state recordModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	_, warnings, err := send[any](ctx, r.client, "DELETE",
		"/zones/"+seg(state.Zone.ValueString())+"/records/"+seg(state.ID.ValueString()), nil)
	if err != nil && !isNotFound(err) {
		apiErr(&resp.Diagnostics, "delete record", err)
		return
	}
	warn(&resp.Diagnostics, warnings)
}

func recordSnapshot(r Record) map[string]any {
	return map[string]any{"type": r.Type, "name": r.Name, "content": r.Content}
}

func recordToModel(r Record, m *recordModel, snap snapshot) {
	m.ID = types.StringValue(r.ID)
	m.Type = snap.str("type", r.Type, m.Type)
	m.Name = snap.str("name", r.Name, m.Name)
	m.FQDN = types.StringValue(r.Name)
	m.Content = snap.str("content", r.Content, m.Content)
	m.TTL = types.Int64Value(r.TTL)
	if r.Priority != nil {
		m.Priority = types.Int64Value(*r.Priority)
	} else {
		m.Priority = types.Int64Null()
	}
	m.Disabled = types.BoolValue(r.Disabled)
	m.Comment = ptrStr(r.Comment)
}
