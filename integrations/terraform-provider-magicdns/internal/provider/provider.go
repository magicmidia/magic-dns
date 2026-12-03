package provider

import (
	"context"
	"os"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var _ provider.Provider = (*magicdnsProvider)(nil)

type magicdnsProvider struct{ version string }

func New(version string) func() provider.Provider {
	return func() provider.Provider { return &magicdnsProvider{version: version} }
}

func (p *magicdnsProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "magicdns"
	resp.Version = p.version
}

func (p *magicdnsProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Manages MagicDNS through its public API v1.",
		Attributes: map[string]schema.Attribute{
			"endpoint": schema.StringAttribute{
				Optional:    true,
				Description: "Control Plane URL (e.g. https://dns.example.com). Env: MAGICDNS_ENDPOINT.",
			},
			"token": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "API token (Sanctum, Profile > API tokens). Env: MAGICDNS_TOKEN.",
			},
		},
	}
}

func (p *magicdnsProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg struct {
		Endpoint types.String `tfsdk:"endpoint"`
		Token    types.String `tfsdk:"token"`
	}
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	endpoint, token := os.Getenv("MAGICDNS_ENDPOINT"), os.Getenv("MAGICDNS_TOKEN")
	if v := cfg.Endpoint.ValueString(); v != "" {
		endpoint = v
	}
	if v := cfg.Token.ValueString(); v != "" {
		token = v
	}
	if endpoint == "" || token == "" {
		resp.Diagnostics.AddError("Missing MagicDNS credentials",
			"Set endpoint and token in the provider block or MAGICDNS_ENDPOINT and MAGICDNS_TOKEN.")
		return
	}
	c := NewClient(endpoint, token)
	resp.ResourceData = c
	resp.DataSourceData = c
}

func (p *magicdnsProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{newZoneResource, newRecordResource, newViewResource, newFilterPolicyResource, newAPITokenResource}
}

func (p *magicdnsProvider) DataSources(context.Context) []func() datasource.DataSource {
	return []func() datasource.DataSource{newZoneDataSource, newNodesDataSource}
}
