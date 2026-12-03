package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// errNotFound marks a 404, so Read can drop the resource from state.
var errNotFound = errors.New("not found")

// Client talks to the MagicDNS public API v1 (docs/08_API_V1.md) with a Sanctum bearer token.
type Client struct {
	base  string // ".../api/v1"
	token string
	http  *http.Client
}

func NewClient(endpoint, token string) *Client {
	base := strings.TrimSuffix(strings.TrimRight(endpoint, "/"), "/api/v1") + "/api/v1"
	return &Client{base: base, token: token, http: &http.Client{Timeout: 60 * time.Second}}
}

// apiError keeps the Laravel message and the 422 field errors readable in Terraform diagnostics.
type apiError struct {
	Status  int
	Message string              `json:"message"`
	Errors  map[string][]string `json:"errors"`
}

func (e *apiError) Error() string {
	msg := fmt.Sprintf("MagicDNS API %d: %s", e.Status, e.Message)
	fields := make([]string, 0, len(e.Errors))
	for f := range e.Errors {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	for _, f := range fields {
		msg += fmt.Sprintf("\n  %s: %s", f, strings.Join(e.Errors[f], "; "))
	}
	return msg
}

// do sends body as JSON and decodes the response into out (both optional).
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusNotFound {
		return errNotFound
	}
	if resp.StatusCode >= 300 {
		e := &apiError{Status: resp.StatusCode}
		if json.Unmarshal(data, e) != nil || e.Message == "" {
			e.Message = strings.TrimSpace(string(data))
		}
		return e
	}
	if out == nil || len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, out)
}

// envelope is the JsonResource wrapper `{data, meta}`.
type envelope[T any] struct {
	Data T `json:"data"`
	Meta struct {
		Warnings []string `json:"warnings"`
	} `json:"meta"`
}

func get[T any](ctx context.Context, c *Client, path string, query url.Values) (T, error) {
	var env envelope[T]
	err := c.do(ctx, http.MethodGet, path, query, nil, &env)
	return env.Data, err
}

func send[T any](ctx context.Context, c *Client, method, path string, body any) (T, []string, error) {
	var env envelope[T]
	err := c.do(ctx, method, path, nil, body, &env)
	return env.Data, env.Meta.Warnings, err
}

func seg(s string) string { return url.PathEscape(s) }

// --- API shapes (docs/08 "Recursos") ---

type Zone struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	ViewID     string   `json:"view_id"`
	View       string   `json:"view"`
	Serial     int64    `json:"serial"`
	DNSSEC     bool     `json:"dnssec"`
	DS         []string `json:"ds"`
	Forwarders []string `json:"forwarders"`
	ClusterIDs []string `json:"cluster_ids"` // Onda 12 (docs/16 C2); absent on older panels
	SOA        struct {
		PrimaryNS  string `json:"primary_ns"`
		AdminEmail string `json:"admin_email"`
		Refresh    int64  `json:"refresh"`
		Retry      int64  `json:"retry"`
		Expire     int64  `json:"expire"`
		Minimum    int64  `json:"minimum"`
	} `json:"soa"`
}

type Record struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Content  string  `json:"content"`
	TTL      int64   `json:"ttl"`
	Priority *int64  `json:"priority"`
	Disabled bool    `json:"disabled"`
	Comment  *string `json:"comment"`
}

type View struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	MatchCIDRs []string `json:"match_cidrs"`
	Priority   int64    `json:"priority"`
}

type Policy struct {
	ID                string          `json:"id,omitempty"`
	Name              string          `json:"name"`
	Priority          *int64          `json:"priority,omitempty"`
	TargetCIDRsV4     []string        `json:"target_cidrs_v4"`
	TargetCIDRsV6     []string        `json:"target_cidrs_v6"`
	TargetMACs        []string        `json:"target_macs"`
	TargetClientIDs   []string        `json:"target_client_ids"`
	BlockMode         string          `json:"block_mode"`
	CustomBlockIPv4   *string         `json:"custom_block_ipv4"`
	CustomBlockIPv6   *string         `json:"custom_block_ipv6"`
	SafeSearchEnabled bool            `json:"safe_search_enabled"`
	BlockedServices   []string        `json:"blocked_services"`
	BlocklistIDs      []string        `json:"blocklist_ids"`
	Schedule          json.RawMessage `json:"schedule"`
	Enabled           bool            `json:"enabled"`
	LogMode           string          `json:"log_mode"`
}

// APIToken is a token of the calling account (docs/08 "Gestão de tokens"); the secret is only in the create response.
type APIToken struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Abilities []string `json:"abilities"`
	ZoneIDs   []string `json:"zone_ids"`
	ExpiresAt *string  `json:"expires_at"`
}

type Node struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Cluster *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"cluster"`
	Driver          string  `json:"driver"`
	SyncMode        string  `json:"sync_mode"`
	Version         *string `json:"version"`
	LastHeartbeatAt *string `json:"last_heartbeat_at"`
	ZonesSynced     int64   `json:"zones_synced"`
	ZonesTotal      int64   `json:"zones_total"`
}

// findRecord reads one record: API v1 has no GET /zones/{zone}/records/{record}, so it lists the zone filtered by type.
func (c *Client) findRecord(ctx context.Context, zone, id, rrtype string) (Record, error) {
	q := url.Values{}
	if rrtype != "" {
		q.Set("filter[type]", rrtype)
	}
	list, err := get[[]Record](ctx, c, "/zones/"+seg(zone)+"/records", q)
	if err != nil {
		return Record{}, err
	}
	for _, r := range list {
		if r.ID == id {
			return r, nil
		}
	}
	if rrtype != "" { // the type may have changed outside Terraform
		return c.findRecord(ctx, zone, id, "")
	}
	return Record{}, errNotFound
}
