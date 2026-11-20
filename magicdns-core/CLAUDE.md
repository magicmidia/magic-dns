# magicdns-core — bibliotecas compartilhadas, CLI, TUI e processo

```
crates/magic-dns-proto    código gerado de proto/ (tonic/prost)
crates/magic-dns-core     tipos de domínio DNS, parser wire-format zero-copy, wrapper LMDB
crates/magic-dns-filter   motor de filtragem (hashes ordenados de domínios, RegexSet, CIDR v4/v6; docs/10)
crates/magic-dns-gateway  gateway gRPC do Control Plane (ADR-008)
crates/magic-dns-resolver recursão, forwarder, cache L1 e DNS64 (Onda 5)
crates/magic-dns-cli      binário magic-dns-cli (clap) — docs/04_UI_UX_BLUEPRINT.md §2
crates/magic-dns-tui      binário magic-dns-tui (ratatui + crossterm) — §3
process/                  supervisão do serviço (units systemd, start/stop/reload, healthcheck)
scripts/                  scripts operacionais
```

- CLI e TUI falam com o daemon via gRPC em Unix socket (`/run/magic-dns/daemon.sock`) e, em modo remoto, com o Control Plane.
- Exit codes da CLI: 0 ok, 1 genérico, 2 validação RFC, 3 conectividade, 4 sync/driver.
- Os crates de biblioteca não dependem de tokio a menos que necessário; nada de `unwrap()` em código de produção.
