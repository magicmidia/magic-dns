# Fuzzing (cargo-fuzz)

Crate `magicdns-fuzz` com alvos [libFuzzer](https://llvm.org/docs/LibFuzzer.html) para as partes do
MagicDNS que leem dados de fora. Fica **fora do workspace** (`exclude = ["fuzz"]` no `Cargo.toml` da
raiz, e um `[workspace]` próprio aqui): os builds estáveis (`cargo build/test --workspace`) não o veem.
Exige **nightly** e Linux (no Windows, use o WSL).

## Alvos

| Alvo | O que exercita |
|---|---|
| `parse_query` | `magic_dns_core::wire::parse_query` (parser do hot path) com qualquer datagrama |
| `answer` | `resolve::answer_with` (e `alias_target`/`alias_local`/`upstream` nas rotas que devolve) sobre um store fixo: zona sem DNSSEC, zona NSEC e zona NSEC3 "assinadas", view com ALIAS, zonas forward/stub. Toda resposta precisa caber no buffer, respeitar o limite UDP e ser decodificável pelo hickory-proto (teste diferencial, ADR-009) |
| `encode_rdata` | `encode::rdata` (tipo escolhido pelo 1º byte + conteúdo livre) e `rdata_to_text` |
| `snapshot_json` | mapeamento JSON do snapshot → proto do gateway (`snapshot::to_proto` e `snapshot::delta`; o módulo é incluído por `#[path]`, sem mudar o crate do gateway) |
| `update_decode` | decodificador RFC 2136 do nó (`magicdns-server/src/update/convert.rs`, incluído por `#[path]`): pré-requisitos e operações de qualquer mensagem UPDATE convertem ou são recusados, sem pânico |

## Instalação (uma vez, no espaço do usuário)

```bash
rustup toolchain install nightly --profile minimal
cargo +nightly install cargo-fuzz --locked
```

## Rodar

```bash
cd fuzz
# build de todos os alvos (no WSL, um target-dir fora de /mnt/c é bem mais rápido)
cargo +nightly fuzz build --target-dir ~/magicdns-fuzz-target
# um alvo por 5 minutos, com corpus fora do repositório
cargo +nightly fuzz run answer --target-dir ~/magicdns-fuzz-target ~/magicdns-fuzz-corpus/answer -- \
  -max_total_time=300 -print_final_stats=1
```

Os builds do cargo-fuzz ligam `debug-assertions`: overflow aritmético e `debug_assert!` de
dependências também viram crash.

## Quando um crash aparece

1. O libFuzzer grava a entrada em `fuzz/artifacts/<alvo>/crash-*` (ignorado pelo git).
2. Reproduza: `cargo +nightly fuzz run <alvo> fuzz/artifacts/<alvo>/crash-...`.
3. Corrija a causa no crate afetado e **transforme a entrada em teste de regressão normal**
   (`cargo test`), perto do código corrigido — ex.: `encode::tests::fuzz_regressions`.

## Histórico

Rodada de hardening pós-0.12.0 (≥ 5 min por alvo). Crashes encontrados e corrigidos, ambos em
`encode_rdata` (regressões em `encode::tests::fuzz_regressions`): RDATA genérica vazia derrubava
`rdata_to_text` (`debug_assert` do `NULL::with` do hickory) e um comprimento RFC 3597 gigante
estourava `len * 2` em `generic_rdata`.
