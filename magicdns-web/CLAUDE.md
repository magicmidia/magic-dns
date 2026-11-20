# magicdns-web — Control Plane

Laravel 13 · PHP 8.4 · Inertia v3 · Vue 3.5 (TS, Composition API) · Tailwind v4 · FlyonUI · PostgreSQL 18.

@AGENTS.md

## Arquitetura (docs/02_ARCHITECTURE_AND_MODULARITY.md §3–4)

- Monólito modular com `nwidart/laravel-modules` em `Modules/`: `Core`, `Nodes`, `Zones`, `Filtering`, `Telemetry`, `Drivers`.
- Módulos **não** acessam models Eloquent uns dos outros: comunicação via contratos (interfaces), DTOs (`spatie/laravel-data`) e eventos de domínio.
- Todo nó (inclusive `magic-dnsd`) é operado por driver (`DnsEngineDriverInterface` + interfaces segregadas + `capabilities()`). Nada de `if ($node->type === 'bind')`.
- Chaves primárias **ULID** em todas as tabelas (`HasUlids`). Segredos de driver com cast `encrypted`.

## Pacotes adotados

Sanctum (tokens com escopos), Fortify (login + MFA TOTP), Horizon (filas Redis — roda no WSL/Linux; no Windows use `queue:work`), Reverb (tempo real), Spatie: permission, activitylog, data, query-builder, model-states, settings, health, backup.
Qualidade: Pest, Larastan (nível 6), Pint, Rector.

## Frontend

- Identidade em `docs/design/identity/CLAUDE.md`: Marinho & Coral, Geist + Geist Mono (IPs, FQDNs, serials, logs), cards radius ~13px, inputs/botões 8px, ícones Lucide stroke 1.5.
- Temas FlyonUI `magicdns` / `magicdns-dark` em `resources/css/app.css`; use classes/tokens do tema, nunca cores literais.
- Importe JS do FlyonUI por componente, nunca o bundle inteiro. Code-splitting por página; virtual scroll (> 500 linhas).
- Textos via `$t('…')` com `lang/pt_BR.json` e `lang/en.json`.
