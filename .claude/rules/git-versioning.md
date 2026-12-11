# Git, versionamento e ondas

- Branch `main` estável; uma branch por onda: `wave/NN-nome` (ex.: `wave/01-core-zones`). Merge na `main` ao fim da onda, após checagem do Fable e aplicação das correções, seguindo direto para a próxima onda (sem pedir aprovação de merge).
- Conventional Commits em inglês: `feat(web): …`, `fix(server): …`, `chore(core): …`, `docs: …`. Escopos: `web`, `server`, `core`, `proto`, `deploy`, `docs`, `ai`.
- Versão única no arquivo `VERSION` (e `workspace.package.version` no `Cargo.toml`, mantidos iguais).
  - Onda concluída → `0.X.0`. Correção pequena → `0.0.X` (patch).
  - `1.0.0` **somente** com 100% do Roadmap concluído **e** autorização explícita do usuário.
- `CHANGELOG.md` no formato Keep a Changelog, em pt-BR: toda mudança entra em `[Não lançado]` e vira seção versionada no release.
- Remoto `origin` = `github.com/magicmidia/magic-dns`. A `main` local fica **sempre alinhada** com a `main` do GitHub.
- Tag anotada `vX.Y.Z` a cada release. Ao fechar uma release: push da `main`, da tag e da branch da onda/correção, e GitHub Release `vX.Y.Z` com as notas da seção do `CHANGELOG.md` (marcada como Latest). Nunca force-push na `main`. Fora das releases, não faça push sem pedido do usuário.
- Ao fim de cada onda: atualizar `ROADMAP.md` (status dos itens), `CHANGELOG.md`, `VERSION`, `Cargo.toml`, Helm `Chart.yaml` e `galaxy.yml` da coleção Ansible.
