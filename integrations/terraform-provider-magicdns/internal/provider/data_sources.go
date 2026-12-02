package provider

import (
	"context"
	"net/url"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type dsClient struct{ withClient }

func (d *dsClient) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	d.setClient(req.ProviderData, &resp.Diagnostics)
}

// --- magicdns_zone ---

type zoneDataSource struct{ dsClient }

func newZoneDataSource() datasource.DataSource { return &zoneDataSource{} }

type zoneDataModel struct {
	ID         types.String `tfsdk:"id"`
	Name       types.String `tfsdk:"name"`
	Type       types.String `tfsdk:"type"`
	View       types.String `tfsdk:"view"`
	Serial     types.Int64  `tfsdk:"serial"`
	DNSSEC     types.Bool   `tfsdk:"dnssec"`
	DS         types.List   `tfsdk:"ds"`
	Forwarders types.List   `tfsdk:"forwarders"`
}

func (d *zoneDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_zone"
}

func (d *zoneDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Looks up a zone by name or ULID (GET /api/v1/zones/{zone}).",
		Attributes: map[string]schema.Attribute{
			"id":         schema.StringAttribute{Optional: true, Computed: true, Description: "Zone ULID (or set name)."},
			"name":       schema.StringAttribute{Optional: true, Computed: true, Description: "Zone name (or set id)."},
			"type":       schema.StringAttribute{Computed: true},
			"view":       schema.StringAttribute{Computed: true},
			"serial":     schema.Int64Attribute{Computed: true},
			"dnssec":     schema.BoolAttribute{Computed: true},
			"ds":         schema.ListAttribute{ElementType: types.StringType, Computed: true},
			"forwarders": schema.ListAttribute{ElementType: types.StringType, Computed: true},
		},
	}
}

func (d *zoneDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m zoneDataModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	key := m.ID.ValueString()
	if key == "" {
		key = m.Name.ValueString()
	}
	if key == "" {
		resp.Diagnostics.AddError("Missing zone", "Set id or name.")
		return
	}
	z, err := get[Zone](ctx, d.client, "/zones/"+seg(key), nil)
	if err != nil {
		apiErr(&resp.Diagnostics, "read zone "+key, err)
		return
	}
	m = zoneDataModel{
		ID: types.StringValue(z.ID), Name: types.StringValue(z.Name), Type: types.StringValue(z.Type),
		View: types.StringValue(z.View), Serial: types.Int64Value(z.Serial), DNSSEC: types.BoolValue(z.DNSSEC),
		DS: strList(nz(z.DS)), Forwarders: strList(nz(z.Forwarders)),
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}

// --- magicdns_nodes ---

type nodesDataSource struct{ dsClient }

func newNodesDataSource() datasource.DataSource { return &nodesDataSource{} }

type nodeItem struct {
	ID              types.String `tfsdk:"id"`
	Name            types.String `tfsdk:"name"`
	Status          types.String `tfsdk:"status"`
	ClusterID       types.String `tfsdk:"cluster_id"`
	Cluster         types.String `tfsdk:"cluster"`
	Driver          types.String `tfsdk:"driver"`
	SyncMode        types.String `tfsdk:"sync_mode"`
	Version         types.String `tfsdk:"version"`
	LastHeartbeatAt types.String `tfsdk:"last_heartbeat_at"`
	ZonesSynced     types.Int64  `tfsdk:"zones_synced"`
	ZonesTotal      types.Int64  `tfsdk:"zones_total"`
}

type nodesModel struct {
	Cluster types.String `tfsdk:"cluster"`
	Status  types.String `tfsdk:"status"`
	Nodes   []nodeItem   `tfsdk:"nodes"`
}

func (d *nodesDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_nodes"
}

func (d *nodesDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	str := schema.StringAttribute{Computed: true}
	resp.Schema = schema.Schema{
		Description: "Lists DNS nodes visible to the token (GET /api/v1/nodes).",
		Attributes: map[string]schema.Attribute{
			"cluster": schema.StringAttribute{Optional: true, Description: "Filter: cluster ULID or name."},
			"status":  schema.StringAttribute{Optional: true, Description: "Filter: online, offline, isolated…"},
			"nodes": schema.ListNestedAttribute{Computed: true, NestedObject: schema.NestedAttributeObject{
				Attributes: map[string]schema.Attribute{
					"id": str, "name": str, "status": str, "cluster_id": str, "cluster": str, "driver": str,
					"sync_mode": str, "version": str, "last_heartbeat_at": str,
					"zones_synced": schema.Int64Attribute{Computed: true}, "zones_total": schema.Int64Attribute{Computed: true},
				},
			}},
		},
	}
}

func (d *nodesDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var m nodesModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &m)...)
	if resp.Diagnostics.HasError() {
		return
	}
	q := url.Values{}
	if v := m.Cluster.ValueString(); v != "" {
		q.Set("filter[cluster]", v)
	}
	if v := m.Status.ValueString(); v != "" {
		q.Set("filter[status]", v)
	}
	nodes, err := get[[]Node](ctx, d.client, "/nodes", q)
	if err != nil {
		apiErr(&resp.Diagnostics, "list nodes", err)
		return
	}
	m.Nodes = make([]nodeItem, 0, len(nodes))
	for _, n := range nodes {
		it := nodeItem{
			ID: types.StringValue(n.ID), Name: types.StringValue(n.Name), Status: types.StringValue(n.Status),
			ClusterID: types.StringNull(), Cluster: types.StringNull(), Driver: types.StringValue(n.Driver),
			SyncMode: types.StringValue(n.SyncMode), Version: ptrStr(n.Version), LastHeartbeatAt: ptrStr(n.LastHeartbeatAt),
			ZonesSynced: types.Int64Value(n.ZonesSynced), ZonesTotal: types.Int64Value(n.ZonesTotal),
		}
		if n.Cluster != nil {
			it.ClusterID, it.Cluster = types.StringValue(n.Cluster.ID), types.StringValue(n.Cluster.Name)
		}
		m.Nodes = append(m.Nodes, it)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &m)...)
}
