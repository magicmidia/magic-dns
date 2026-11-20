---
paths:
  - "magicdns-web/resources/**/*.{vue,ts,css}"
  - "magicdns-web/Modules/**/resources/**/*.{vue,ts}"
---

# Vue 3 / TypeScript / FlyonUI

- `<script setup lang="ts">`, Composition API, props/emits tipados (`defineProps<…>()`). Sem Options API.
- Páginas Inertia em `resources/js/Pages`; estado vem das props do servidor — sem store global salvo necessidade aprovada.
- UI com classes FlyonUI e tokens dos temas `magicdns`/`magicdns-dark`; nunca cores literais. Siga `docs/design/identity/CLAUDE.md`.
- Fonte mono (`font-mono`) para IPs, FQDNs, serials, TTLs e logs.
- Ícones: `lucide-vue-next`, `:stroke-width="1.5"`.
- JS do FlyonUI importado por componente; ECharts com imports modulares (`echarts/core`); virtual scroll (`@tanstack/vue-virtual`) acima de 500 linhas.
- Tempo real via Echo/Reverb com throttling de 1s em gráficos.
- Todo texto visível via `$t()`; chaves em inglês, traduções em `lang/pt_BR.json` e `lang/en.json`.
- Acessibilidade: navegação por teclado, `:focus-visible`, rótulos em controles sem texto.
- Antes de finalizar: `npm run typecheck` e `npm run build`.
