# magicdns-server — magic-dnsd (Data Plane)

Daemon DNS em Rust (edition 2024). Runtime alvo: Linux (x86_64/ARM64). Desenvolva e rode no **WSL2 Ubuntu**; no Windows, apenas `cargo check`.

Referências: `docs/02_ARCHITECTURE_AND_MODULARITY.md` §5, `docs/03_DATA_AND_SYNC_SPEC.md` §3–5, ADR-001/002/004/006/007.

Princípios:
- Zero dependência síncrona do Control Plane no hot path; tudo resolvido de RAM/LMDB.
- Zero alocação na heap em cache hit; buffers pré-alocados por worker.
- Telemetria só por canal não bloqueante (drop-oldest), nunca I/O síncrono por query.
- Privilégios: bind em portas baixas e depois rodar como usuário `magic-dns`.
- Lógica reutilizável (tipos, parser, filtro, proto) vive em `magicdns-core/crates/`, não aqui.
- Decisão hickory-dns vs. parser próprio: ADR pendente na onda da engine — não escolha sem aprovação.
