terraform {
  required_providers {
    magicdns = {
      source = "magicdns/magicdns"
    }
  }
}

# endpoint e token também podem vir de MAGICDNS_ENDPOINT e MAGICDNS_TOKEN.
provider "magicdns" {
  endpoint = "https://dns.example.com"
}

resource "magicdns_view" "lan" {
  name        = "lan"
  match_cidrs = ["10.0.0.0/8", "fd00::/8"]
  priority    = 10
}

resource "magicdns_zone" "corp" {
  name            = "corp.example."
  view            = magicdns_view.lan.name
  soa_primary_ns  = "ns1.corp.example."
  soa_admin_email = "hostmaster@corp.example"
  dnssec          = true
}

resource "magicdns_record" "www" {
  zone    = magicdns_zone.corp.id
  type    = "A"
  name    = "www"
  content = "10.0.0.10"
  ttl     = 300
}

resource "magicdns_record" "mx" {
  zone     = magicdns_zone.corp.id
  type     = "MX"
  name     = "@"
  content  = "mail.corp.example."
  priority = 10
}

resource "magicdns_zone" "upstream" {
  name       = "partner.example."
  type       = "forward"
  forwarders = ["192.0.2.53", "tls://198.51.100.53@dns.partner.example"]
}

resource "magicdns_filter_policy" "office" {
  name             = "Escritório"
  target_cidrs_v4  = ["192.168.10.0/24"]
  block_mode       = "nxdomain"
  blocked_services = ["tiktok"]
  schedule = jsonencode({
    timezone = "America/Sao_Paulo"
    days     = { mon = [["08:00", "18:00"]], tue = [["08:00", "18:00"]] }
  })
}

# Token do CI; o segredo fica em magicdns_api_token.ci.token (sensível).
resource "magicdns_api_token" "ci" {
  name            = "ci"
  abilities       = ["zones:read", "records:write"]
  expires_in_days = 90

  lifecycle {
    create_before_destroy = true
  }
}

data "magicdns_nodes" "online" {
  status = "online"
}

output "ds" {
  value = magicdns_zone.corp.ds
}

output "online_nodes" {
  value = [for n in data.magicdns_nodes.online.nodes : n.name]
}
