package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

// Narrow views of the framework's response fields, shared by Create and Update.
type (
	diagnostics = diag.Diagnostics
	privateData interface {
		SetKey(context.Context, string, []byte) diag.Diagnostics
	}
	stateSetter interface {
		Set(context.Context, any) diag.Diagnostics
	}
)

// withClient is embedded by every resource and data source to receive the configured API client.
type withClient struct{ client *Client }

func (w *withClient) setClient(data any, diags *diag.Diagnostics) {
	if data == nil { // ValidateConfig runs before the provider is configured
		return
	}
	c, ok := data.(*Client)
	if !ok {
		diags.AddError("Unexpected provider data", fmt.Sprintf("expected *Client, got %T", data))
		return
	}
	w.client = c
}

func (w *withClient) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	w.setClient(req.ProviderData, &resp.Diagnostics)
}

func apiErr(diags *diag.Diagnostics, action string, err error) {
	diags.AddError("MagicDNS: "+action, err.Error())
}

func isNotFound(err error) bool { return errors.Is(err, errNotFound) }

func warn(diags *diag.Diagnostics, warnings []string) {
	for _, w := range warnings {
		diags.AddWarning("MagicDNS", w)
	}
}

// known reports a configured (or planned) value Terraform already knows.
func known(v interface {
	IsNull() bool
	IsUnknown() bool
}) bool {
	return !v.IsNull() && !v.IsUnknown()
}

func nz(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func strList(s []string) types.List {
	vals := make([]types.String, 0, len(s))
	for _, v := range s {
		vals = append(vals, types.StringValue(v))
	}
	l, _ := types.ListValueFrom(context.Background(), types.StringType, vals)
	return l
}

func listStrings(ctx context.Context, l types.List) []string {
	out := []string{}
	if known(l) {
		_ = l.ElementsAs(ctx, &out, false)
	}
	return out
}

func setStrings(ctx context.Context, s types.Set) []string {
	out := []string{}
	if known(s) {
		_ = s.ElementsAs(ctx, &out, false)
	}
	return out
}

func strPtr(v types.String) *string {
	if !known(v) {
		return nil
	}
	s := v.ValueString()
	return &s
}

func ptrStr(p *string) types.String {
	if p == nil {
		return types.StringNull()
	}
	return types.StringValue(*p)
}

// sameFQDN compares DNS names the way the API normalizes them (lowercase, trailing dot).
func sameFQDN(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, "."), strings.TrimSuffix(b, "."))
}

// snapshot is what the API returned at the last apply, kept in private state. The API normalizes names, CIDRs,
// MACs and record content; while it still returns the snapshot value, Read keeps the configured spelling, so a
// normalized value does not cause a perpetual diff, and a change made outside Terraform still shows up.
type snapshot map[string]json.RawMessage

const snapshotKey = "api"

func loadSnapshot(ctx context.Context, p interface {
	GetKey(context.Context, string) ([]byte, diag.Diagnostics)
}) snapshot {
	s := snapshot{}
	if b, _ := p.GetKey(ctx, snapshotKey); len(b) > 0 {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

func saveSnapshot(ctx context.Context, p interface {
	SetKey(context.Context, string, []byte) diag.Diagnostics
}, values map[string]any) (snapshot, diag.Diagnostics) {
	b, _ := json.Marshal(values)
	s := snapshot{}
	_ = json.Unmarshal(b, &s)
	return s, p.SetKey(ctx, snapshotKey, b)
}

func (s snapshot) same(field string, api any) bool {
	b, _ := json.Marshal(api)
	v, ok := s[field]
	return ok && string(v) == string(b)
}

func (s snapshot) str(field, api string, cur types.String) types.String {
	if known(cur) && s.same(field, api) {
		return cur
	}
	return types.StringValue(api)
}

func (s snapshot) list(field string, api []string, cur types.List) types.List {
	if known(cur) && s.same(field, nz(api)) {
		return cur
	}
	return strList(nz(api))
}
