---
paths:
  - "**/*.rs"
  - "**/Cargo.toml"
---

# Rust

- Edition 2024, workspace único na raiz; versões de dependências em `[workspace.dependencies]`, crates usam `dep.workspace = true`.
- Lints do workspace (clippy pedantic, `unsafe_code = "deny"`). `unsafe` só com aprovação e comentário `// SAFETY:` justificando.
- Sem `unwrap()`/`expect()` em código de produção; erros com `thiserror` (libs) e `anyhow` só em binários.
- Hot path: sem alocação por pacote em cache hit, sem locks bloqueantes, sem I/O síncrono; troca de estruturas via `ArcSwap`.
- Código Linux-only (`SO_REUSEPORT`, `io_uring`, Unix socket) atrás de `#[cfg(target_os = "linux")]` para o workspace continuar compilando no Windows.
- Tipos compartilhados no `magic-dns-core`; contratos gerados de `proto/` no `magic-dns-proto` — não duplique tipos.
- Antes de finalizar: `cargo fmt --all`, `cargo clippy --workspace --all-targets`, `cargo test` do crate alterado.
