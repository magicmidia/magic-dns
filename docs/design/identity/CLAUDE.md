# MagicDNS — decisões do projeto

- Padrão visual das telas: estilo shadcn/ui + FlyonUI (cartões brancos arredondados ~12–14px, borda suave 1px, sombra mínima, botões/inputs radius 8px, fonte de UI Geist). NÃO usar as marcas "+" nos cantos nem o visual blueprint do design system Industry.
- Paleta: Marinho & Coral. Primary marinho `oklch(.38 .1 262)` (rampa hue 262), accent coral `oklch(.66 .15 30)` (texto sobre coral em `#14192b`), background `#f6f7f9`, card `#fff`, foreground `#14192b`, muted-fg `oklch(.52 .03 262)`, border `oklch(.91 .012 262)`. Estados: ok `oklch(.6 .13 155)`, warn `oklch(.72 .14 80)`, erro `oklch(.58 .19 22)`.
- Logo: 4a em `MagicDNS Identidade.dc.html` (`<g id="mk4">`): globo com hemisfério esquerdo em linhas (marinho) e direito espelhado em pontos (coral). Wordmark "Magic" (Barlow Condensed 400) + "DNS" (600).
- Favicon / marca reduzida (≤ 32px): 5a em `MagicDNS Identidade.dc.html` e `favicon.svg` — meio disco sólido + 5 pontos coral. Usada também no topo da sidebar.
- Telas: `MagicDNS App.dc.html` (um único DC, troca de tela por estado; tabelas em linhas `display:grid`, ícones Lucide via `<symbol>`). Usuário de exemplo: Marina Teixeira (Administrador).
- Tema claro/escuro: cores do App são variáveis CSS (`--bg`, `--card`, `--fg`, `--primary`, `--accent`, `--ok/--warn/--err`…) definidas no `<helmet>` em `:root` e `:root[data-theme="dark"]`; usar sempre `var(--*)` em markup novo, nunca literais. Responsivo: sidebar vira gaveta ≤ 900px (`data-aside`), tabelas com rolagem horizontal.
- O design system Industry anexado ao projeto NÃO se aplica às telas do App (decisão do usuário); só a prancha de identidade antiga o carrega.
- Cartões de Configurações, formulários e telas de detalhe (servidor, usuário) são dirigidos por dados: `mk({title, desc, fields, sw, kv, choices, table})` no logic class.
- CRUDs do App abrem no modal genérico `fm` (`mkFm({title, sub, icon, cards | steps, save, danger})`; formulários longos usam etapas na lateral). Não criar telas de formulário separadas. Widgets do Dashboard ficam nas chaves `d*` (dStatus, dKpis, dChart, dTopo…).
- Stack alvo do produto: Laravel / Vue / Inertia. Idioma da interface: pt-BR.
