# proto/

Contratos gRPC/Protobuf entre Control Plane (PHP) e Data Plane (Rust) — fonte única (ADR-001).
Pacote `magicdns.v1` em `proto/magicdns/v1/`. Código Rust gerado em `magicdns-core/crates/magic-dns-proto`.

O Control Plane (PHP) não gera stubs gRPC: o servidor gRPC é o `magic-dns-gateway` (ADR-008), em Rust.
