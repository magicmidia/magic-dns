package provider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// fakeAPI is an in-memory MagicDNS API v1 that normalizes like the real one (lowercase FQDNs with trailing dot).
type fakeAPI struct {
	mu      sync.Mutex
	seq     int
	zones   map[string]*Zone
	tokens  map[string]*APIToken
	records map[string][]*Record // by zone ID
}

func fqdn(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) + "." }

func (f *fakeAPI) zone(key string) *Zone {
	for _, z := range f.zones {
		if z.ID == key || z.Name == fqdn(key) {
			return z
		}
	}
	return nil
}

func reply(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer test-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/")
	if parts[0] == "tokens" {
		f.serveTokens(w, r, parts, body)
		return
	}
	if parts[0] != "zones" {
		http.NotFound(w, r)
		return
	}
	if len(parts) == 1 && r.Method == http.MethodPost {
		f.seq++
		z := &Zone{ID: fmt.Sprintf("Z%d", f.seq), Name: fqdn(body["name"].(string)), Type: body["type"].(string),
			View: "default", ViewID: "V0", Serial: 1, DS: []string{}, Forwarders: []string{}}
		z.SOA.PrimaryNS, z.SOA.AdminEmail = fqdn(body["soa_primary_ns"].(string)), body["soa_admin_email"].(string)
		z.SOA.Refresh, z.SOA.Retry, z.SOA.Expire, z.SOA.Minimum = 3600, 600, 1209600, 300
		f.zones[z.ID] = z
		reply(w, http.StatusCreated, z)
		return
	}
	z := f.zone(parts[1])
	if z == nil {
		http.NotFound(w, r)
		return
	}
	switch {
	case len(parts) == 2 && r.Method == http.MethodGet:
		reply(w, http.StatusOK, z)
	case len(parts) == 2 && r.Method == http.MethodPut:
		if v, ok := body["soa_refresh"].(float64); ok {
			z.SOA.Refresh = int64(v)
		}
		z.Serial++
		reply(w, http.StatusOK, z)
	case len(parts) == 2 && r.Method == http.MethodDelete:
		delete(f.zones, z.ID)
		w.WriteHeader(http.StatusNoContent)
	case len(parts) == 3 && r.Method == http.MethodGet:
		out := []*Record{}
		for _, rec := range f.records[z.ID] {
			if t := r.URL.Query().Get("filter[type]"); t == "" || t == rec.Type {
				out = append(out, rec)
			}
		}
		reply(w, http.StatusOK, out)
	case len(parts) == 3 && r.Method == http.MethodPost:
		f.seq++
		rec := &Record{ID: fmt.Sprintf("R%d", f.seq)}
		f.fillRecord(z, rec, body)
		f.records[z.ID] = append(f.records[z.ID], rec)
		reply(w, http.StatusCreated, rec)
	case len(parts) == 4:
		for i, rec := range f.records[z.ID] {
			if rec.ID != parts[3] {
				continue
			}
			if r.Method == http.MethodDelete {
				f.records[z.ID] = append(f.records[z.ID][:i], f.records[z.ID][i+1:]...)
				w.WriteHeader(http.StatusNoContent)
				return
			}
			f.fillRecord(z, rec, body)
			reply(w, http.StatusOK, rec)
			return
		}
		http.NotFound(w, r)
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

// serveTokens fakes /tokens: the secret is returned once, beside `data`.
func (f *fakeAPI) serveTokens(w http.ResponseWriter, r *http.Request, parts []string, body map[string]any) {
	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		out := []*APIToken{}
		for _, t := range f.tokens {
			out = append(out, t)
		}
		reply(w, http.StatusOK, out)
	case len(parts) == 1 && r.Method == http.MethodPost:
		f.seq++
		t := &APIToken{ID: fmt.Sprintf("T%d", f.seq), Name: body["name"].(string)}
		for _, a := range body["abilities"].([]any) {
			t.Abilities = append(t.Abilities, a.(string))
		}
		f.tokens[t.ID] = t
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": t, "token": t.ID + "|plain"})
	case len(parts) == 2 && r.Method == http.MethodDelete && f.tokens[parts[1]] != nil:
		delete(f.tokens, parts[1])
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeAPI) fillRecord(z *Zone, rec *Record, body map[string]any) {
	name := body["name"].(string)
	switch {
	case name == "@":
		name = z.Name
	case !strings.HasSuffix(name, "."):
		name = name + "." + z.Name
	}
	rec.Name, rec.Type, rec.Content = strings.ToLower(name), strings.ToUpper(body["type"].(string)), body["content"].(string)
	rec.TTL = 3600
	if v, ok := body["ttl"].(float64); ok {
		rec.TTL = int64(v)
	}
	rec.Disabled, _ = body["disabled"].(bool)
	z.Serial++
}

func TestZoneAndRecordCRUD(t *testing.T) {
	api := &fakeAPI{zones: map[string]*Zone{}, records: map[string][]*Record{}}
	srv := httptest.NewServer(api)
	defer srv.Close()
	t.Setenv("MAGICDNS_ENDPOINT", srv.URL)
	t.Setenv("MAGICDNS_TOKEN", "test-token")

	config := func(content string, ttl, refresh int) string {
		return fmt.Sprintf(`
resource "magicdns_zone" "corp" {
  name            = "Corp.TEST"
  soa_primary_ns  = "ns1.corp.test"
  soa_admin_email = "hostmaster@corp.test"
  soa_refresh     = %d
}

resource "magicdns_record" "www" {
  zone    = magicdns_zone.corp.id
  type    = "A"
  name    = "www"
  content = %q
  ttl     = %d
}

data "magicdns_zone" "corp" {
  name       = magicdns_zone.corp.name
  depends_on = [magicdns_record.www]
}
`, refresh, content, ttl)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: map[string]func() (tfprotov6.ProviderServer, error){
			"magicdns": providerserver.NewProtocol6WithError(New("test")()),
		},
		CheckDestroy: func(*terraform.State) error {
			if len(api.zones) != 0 {
				return fmt.Errorf("zones left: %d", len(api.zones))
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config("192.0.2.10", 300, 3600),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("magicdns_zone.corp", "name", "Corp.TEST"), // configured spelling kept
					resource.TestCheckResourceAttr("magicdns_zone.corp", "view", "default"),
					resource.TestCheckResourceAttr("magicdns_record.www", "fqdn", "www.corp.test."),
					resource.TestCheckResourceAttr("magicdns_record.www", "name", "www"),
					resource.TestCheckResourceAttr("data.magicdns_zone.corp", "name", "corp.test."),
				),
			},
			{
				Config: config("192.0.2.20", 600, 7200),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("magicdns_record.www", "content", "192.0.2.20"),
					resource.TestCheckResourceAttr("magicdns_record.www", "ttl", "600"),
					resource.TestCheckResourceAttr("magicdns_zone.corp", "soa_refresh", "7200"),
				),
			},
			{
				ResourceName: "magicdns_record.www",
				ImportState:  true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					return "corp.test./" + s.RootModule().Resources["magicdns_record.www"].Primary.ID, nil
				},
				ImportStateVerify: true,
				// Import has no configured spelling: the API's absolute owner name and zone name are stored.
				ImportStateVerifyIgnore: []string{"name", "zone"},
			},
			{
				ResourceName:            "magicdns_zone.corp",
				ImportState:             true,
				ImportStateIdFunc:       func(*terraform.State) (string, error) { return "corp.test", nil },
				ImportStateVerify:       true,
				ImportStateVerifyIgnore: []string{"name", "soa_primary_ns", "serial"}, // the record update bumped the serial
			},
		},
	})
}

func TestAPIToken(t *testing.T) {
	api := &fakeAPI{tokens: map[string]*APIToken{}}
	srv := httptest.NewServer(api)
	defer srv.Close()
	t.Setenv("MAGICDNS_ENDPOINT", srv.URL)
	t.Setenv("MAGICDNS_TOKEN", "test-token")

	config := func(name string) string {
		return fmt.Sprintf(`
resource "magicdns_api_token" "ci" {
  name      = %q
  abilities = ["zones:read", "records:write"]
}
`, name)
	}

	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: map[string]func() (tfprotov6.ProviderServer, error){
			"magicdns": providerserver.NewProtocol6WithError(New("test")()),
		},
		CheckDestroy: func(*terraform.State) error {
			if len(api.tokens) != 0 {
				return fmt.Errorf("tokens left: %d", len(api.tokens))
			}
			return nil
		},
		Steps: []resource.TestStep{
			{
				Config: config("ci"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("magicdns_api_token.ci", "token", "T1|plain"),
					resource.TestCheckResourceAttr("magicdns_api_token.ci", "abilities.#", "2"),
					resource.TestCheckNoResourceAttr("magicdns_api_token.ci", "zone_ids"),
				),
			},
			{
				Config: config("ci-rotated"), // tokens cannot change: a new one replaces the old
				Check:  resource.TestCheckResourceAttr("magicdns_api_token.ci", "token", "T2|plain"),
			},
		},
	})
}

func TestClientErrorMessage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"message":"invalid","errors":{"name":["taken"],"content":["bad IPv4"]}}`))
	}))
	defer srv.Close()
	_, _, err := send[Zone](t.Context(), NewClient(srv.URL+"/api/v1/", "x"), "POST", "/zones", map[string]any{})
	want := "MagicDNS API 422: invalid\n  content: bad IPv4\n  name: taken"
	if err == nil || err.Error() != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}
