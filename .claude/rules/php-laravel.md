---
paths:
  - "magicdns-web/**/*.php"
---

# PHP / Laravel

- PHP 8.4, `declare(strict_types=1);`, tipos explícitos em parâmetros e retornos, promoção de propriedades no construtor.
- Código de domínio fica em `Modules/<Modulo>/` (nwidart). Não acesse models de outro módulo: use contrato, DTO (`spatie/laravel-data`) ou evento.
- Actions de caso de uso pequenas e únicas (`UpsertRecordAction`), sem "services" genéricos.
- Validação na borda (Form Requests / Data objects). Regras RFC de DNS em validadores dedicados (`RfcRecordValidator`).
- PK **ULID** (`HasUlids`) em toda tabela nova; nunca auto-increment exposto.
- Segredos: cast `encrypted`; nunca logue credenciais de driver.
- Autorização via policies + `spatie/laravel-permission`; auditoria via `spatie/laravel-activitylog` em mutações relevantes.
- Estados de entidades (nó, sync, incidente) via `spatie/laravel-model-states`, não strings soltas.
- Filas: jobs idempotentes, com `tries`/`backoff`; fila `sync-high-priority` para propagação de zonas.
- API pública versionada em `/api/v1`, Sanctum com escopos (`zones:read`, `records:write`...), `spatie/laravel-query-builder` para filtros.
- Antes de finalizar: `vendor/bin/pint --dirty`, `composer analyse`, testes Pest do que mudou.
