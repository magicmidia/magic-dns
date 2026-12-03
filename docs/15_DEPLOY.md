# Deploy do MagicDNS (Onda 11)

Guia de implantação: binários estáticos, imagens de container, Kubernetes/Helm, Anycast, ordem de
bootstrap de segredos/CA, backup e atualizações sem downtime. Complementa ADR-001/002/008, docs/07
(contrato interno) e docs/12 (segredos).

| Peça | Artefato | Onde roda |
|---|---|---|
| Control Plane (Laravel) | imagem `control-plane` (FrankenPHP + Octane) | papéis `web`, `horizon`, `reverb`, `scheduler`, `telemetry-live` |
| Gateway gRPC | binário/imagem `magic-dns-gateway` | junto do Control Plane (lê o PostgreSQL) |
| NATS | `nats:2.12` oficial (alpine), TLS + mTLS com a CA interna | junto do Control Plane |
| Nós | binário/imagem `magic-dnsd` (+ `magic-dns-cli`, `magic-dns-tui`) | bare metal (systemd), container ou Kubernetes |
| PostgreSQL 18 / Redis | externos (recomendado) ou subcharts Bitnami | — |

## 1. Binários estáticos (Linux x86_64 e ARM64)

```bash
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
uv tool install cargo-zigbuild --with ziglang      # ou: pip install --user cargo-zigbuild ziglang (sem sudo)
deploy/build/static.sh                              # x86_64 + aarch64; ou: deploy/build/static.sh x86_64
MAGICDNS_BUILD_PODMAN=1 deploy/build/static.sh      # sem toolchain local: builder ghcr.io/rust-cross/cargo-zigbuild
```

O builder do modo podman é fixado por versão e digest no próprio script (`MAGICDNS_BUILDER_IMAGE` sobrescreve;
§9); o toolchain Rust dentro dele segue o `rust-toolchain.toml` via rustup.

Saída em `dist/<versão>/`: `magic-dnsd`, `magic-dns-gateway`, `magic-dns-cli`, `magic-dns-tui` por arquitetura,
um `magicdns-<versão>-linux-<arch>.tar.gz` (binários + `process/`) e `SHA256SUMS`. O script falha se algum
binário sair dinâmico. `dist/linux-amd64|arm64/` é o layout lido pelas imagens.

- **musl + `io_uring`:** o `tokio-uring 0.5.0` não compila contra a libc musl (`msg_controllen` é `u32`), então
  os binários estáticos saem **sem** a feature `io-uring`. `io_uring = true` na config apenas gera um aviso e o
  worker usa epoll + `recvmmsg`/`sendmmsg` (o caminho padrão). Para ligar: `MAGICDNS_DNSD_FEATURES=io-uring`
  quando houver correção/patch do `tokio-uring`, ou um build glibc dinâmico (`cargo build --release -p magic-dnsd
  --features io-uring`).
- Alocador: `magic-dnsd` usa o `mimalloc` como alocador global (também no musl; o malloc da musl é lento sob
  carga e o glibc retinha 600+ MB no cache recursivo). O caminho de cache hit não aloca (ADR-006).
- Verificação: `sha256sum -c SHA256SUMS`; `file magic-dnsd` → `statically linked`.

## 2. Bare metal com systemd

```bash
tar xzf magicdns-<versão>-linux-x86_64.tar.gz && cd magicdns-<versão>-linux-x86_64
sudo install -m 0755 magic-dnsd magic-dns-cli magic-dns-tui /usr/bin/
# usuário, diretórios, config, CA e unit: magicdns-core/process/README.md
```

O nó precisa só do `ca.pem` da CA interna (§4), de um token de registro e de saída para o gateway (gRPC/TLS) e
o NATS (TLS). O gateway roda como serviço do Control Plane com as variáveis de §4 (ex.: unit própria com
`EnvironmentFile=/etc/magic-dns/gateway.env`, modo 0600).

## 3. Imagens de container

Contexto de build = raiz do repositório (o `.dockerignore` da raiz filtra o resto). No Podman, use
`--format docker` para manter o `HEALTHCHECK` (o formato OCI o descarta).

```bash
deploy/build/static.sh                                    # binários em dist/linux-<arch>/
podman build --format docker -f deploy/images/magic-dnsd/Containerfile -t magicdns/magic-dnsd:0.12.0 .
podman build --format docker -f deploy/images/magic-dnsd/Containerfile --target bootstrap -t magicdns/magic-dnsd:0.12.0-bootstrap .
podman build --format docker -f deploy/images/magic-dnsd/Containerfile --target unprivileged -t magicdns/magic-dnsd:0.12.0-unprivileged .
podman build --format docker -f deploy/images/magic-dns-gateway/Containerfile -t magicdns/magic-dns-gateway:0.12.0 .
podman build --format docker -f deploy/images/control-plane/Containerfile -t magicdns/control-plane:0.12.0 \
  --build-arg VITE_REVERB_APP_KEY=<REVERB_APP_KEY> --build-arg VITE_REVERB_HOST=dns.exemplo.com .
# multi-arch: --platform linux/amd64,linux/arm64 --manifest <nome> (precisa de dist/linux-arm64/)
```

| Imagem | Base | Usuário | Saúde |
|---|---|---|---|
| `magic-dnsd` | `distroless/static-debian12:nonroot` | 65532 | `magic-dns-cli status --quiet` (socket de administração) |
| `magic-dnsd:*-unprivileged` | `distroless/static-debian12:nonroot` | 65532 | igual; binário **sem** file capability (§3.1) |
| `magic-dnsd:*-bootstrap` | `busybox:1.37.0-musl` | 65532 | init do Kubernetes (§5) |
| `magic-dns-gateway` | `distroless/static-debian12:nonroot` | 65532 | porta TLS 50051 (sem shell na imagem) |
| `control-plane` | `dunglas/frankenphp:1.13.6-php8.4.28-bookworm` | 10001 | `GET /up` (só o papel `web`) |

Todas as imagens base estão fixadas por versão **e** digest nos `ARG` do topo de cada Containerfile (§9).

### 3.1 magic-dnsd na porta 53 sem root

Duas formas, ambas com o processo como 65532:

| | Padrão (`magic-dnsd:<v>`) | Sem privilégio (`magic-dnsd:<v>-unprivileged`) |
|---|---|---|
| Como abre a :53 | file capability `cap_net_bind_service=+ep` no binário | sysctl `net.ipv4.ip_unprivileged_port_start=0` no namespace de rede |
| Capabilities | `drop: [ALL]`, `add: [NET_BIND_SERVICE]` | `drop: [ALL]` (nenhuma) |
| `allowPrivilegeEscalation` | **`true`** (o `no_new_privs` faz o kernel ignorar file capabilities) | `false` |
| `hostNetwork` | funciona | **não** (o sysctl é do namespace de rede do pod; no host valeria para o nó inteiro) |
| Pod Security Admission | StatefulSet: `baseline` (`restricted` recusa `allowPrivilegeEscalation: true`) | StatefulSet: `restricted` |

Nos dois casos o DaemonSet (`hostPath` + init `data-owner` como root) e o `hostNetwork` exigem namespace
`privileged`; os demais pods do chart cumprem `restricted`.
| Helm | `nodes.unprivilegedPorts: false` (padrão) | `nodes.unprivilegedPorts: true` |

- O padrão continua `false`: é o único que funciona com `hostNetwork` e em clusters que proíbem sysctls. O custo é
  `allowPrivilegeEscalation: true` — o único ganho possível é a própria `NET_BIND_SERVICE` do arquivo (o binário
  não é setuid e o processo não é root), mas o `no_new_privs` fica desligado no container.
- Com a imagem padrão e `NET_BIND_SERVICE` removida do container, o `exec` falha com `Operation not permitted`
  (binário com capability efetiva que o kernel não pode conceder). A `-unprivileged` sem o sysctl falha no bind
  com `Permission denied`.
- `ip_unprivileged_port_start` está na lista de sysctls seguros do Kubernetes (≥ 1.22): não precisa de
  `--allowed-unsafe-sysctls` no kubelet.
- Volumes: `/var/lib/magic-dns` (LMDB + identidade em `tls/`) persistente; `/run/magic-dns` (socket 0660) efêmero.
  O root pode ser somente leitura.

```bash
podman run -d --name ns1 -p 53:53/udp -p 53:53/tcp \
  -v ./magic-dnsd.toml:/etc/magic-dns/magic-dnsd.toml:ro -v ./ca.pem:/etc/magic-dns/ca.pem:ro \
  -v magicdns-ns1:/var/lib/magic-dns magicdns/magic-dnsd:0.12.0
podman run --rm -v magicdns-ns1:/var/lib/magic-dns -v ./magic-dnsd.toml:/etc/magic-dns/magic-dnsd.toml:ro \
  -v ./ca.pem:/etc/magic-dns/ca.pem:ro magicdns/magic-dnsd:0.12.0 --config /etc/magic-dns/magic-dnsd.toml --register <token>
```

### 3.2 Control Plane (FrankenPHP + Laravel Octane)

Uma imagem, um processo por container, escolhido pelo comando:

| Comando | Processo | Réplicas |
|---|---|---|
| `web` | `octane:frankenphp` (modo worker) em :8000 (`OCTANE_PORT`, `OCTANE_WORKERS`, `OCTANE_MAX_REQUESTS`) | N |
| `horizon` | filas Redis | 1+ |
| `reverb` | WebSocket em :8080 (`REVERB_SERVER_PORT`) | 1 (mais exige `REVERB_SCALING_ENABLED`) |
| `scheduler` | `schedule:work` | **exatamente 1** |
| `telemetry-live` | LISTEN `magicdns_query_logs` → Reverb (docs/11) | **exatamente 1** |
| `migrate` | `migrate --force` (aceita `--isolated`) + seeder de papéis/permissões (idempotente; necessário a cada upgrade) | Job/init |
| `artisan …` | qualquer comando | — |

- Os papéis de longa duração fazem `config:cache`, `route:cache` e `event:cache` no start (o ambiente vem de
  variáveis). Configuração: as mesmas chaves do `.env.example` como variáveis de ambiente.
- **Root somente leitura:** só `/app/storage`, `/app/bootstrap/cache`, `/config` e `/data` (Caddy) e `/tmp` precisam
  ser graváveis (o Helm monta `emptyDir`; o entrypoint recria a árvore de `storage/`, e o Laravel regenera
  `packages.php`/`services.php`). Podman: `--read-only --tmpfs /app/storage --tmpfs /app/bootstrap/cache
  --tmpfs /config --tmpfs /data --tmpfs /tmp`.
- **Sem capabilities:** a imagem remove a file capability que o `frankenphp` traz da base (`setcap -r`); sem isso
  o `exec` do servidor falha com `Operation not permitted` sob `capabilities: {drop: [ALL]}`. O Octane escuta
  em :8000, então nenhuma capability é necessária.
- Reverb no navegador: em runtime, a página recebe `REVERB_APP_KEY` e `REVERB_HOST/PORT/SCHEME` (meta
  `reverb-config`, só dados públicos) — a mesma imagem serve qualquer ambiente; `VITE_REVERB_*` da build fica só
  como fallback quando `BROADCAST_CONNECTION` não é `reverb` ou falta chave/host. Sem chave, o Live Tail cai para
  polling de 5 s (docs/11). `REVERB_HOST/PORT/SCHEME` devem ser o host **público** que o navegador alcança, pois o
  CSP libera o WebSocket a partir deles.
- **Atrás de proxy/ingress com TLS:** defina `TRUSTED_PROXIES` com os IPs/CIDRs do proxy (seção final, "Proxies e
  TLS no ingress"); sem isso redirecionamentos e URLs saem em `http://`.

## 4. Segredos, CA interna e ordem de bootstrap

| Segredo | Laravel | Gateway | Protege | Gerar |
|---|---|---|---|---|
| `APP_KEY` | `APP_KEY` | — | chave privada da CA interna, conta ACME, credenciais de drivers, canais de notificação, sessões | `php artisan key:generate --show` |
| KEK | `MAGICDNS_SECRETS_KEY` | `MAGICDNS_GATEWAY_SECRETS_KEY` | chaves DNSSEC, TSIG e TLS (AES-256-GCM, docs/12 §1) | `openssl rand -base64 32` |
| HMAC interno | `MAGICDNS_INTERNAL_SECRET` | `MAGICDNS_GATEWAY_INTERNAL_SECRET` | API `/internal/v1` (emissão de certificados, registro, heartbeat) | `openssl rand -hex 32` |
| NATS | — | `MAGICDNS_GATEWAY_NATS_PASSWORD` | publicação no NATS (usuário `gateway`) | `openssl rand -hex 24` |
| Emissor do auth callout | — | `MAGICDNS_GATEWAY_NATS_ISSUER_SEED` | JWTs dos nós no NATS (chave pública no `nats.conf`) | `magic-dns-gateway nats-issuer` |
| NATS sistema | — | `MAGICDNS_GATEWAY_NATS_SYS_PASSWORD` | usuário `gateway-sys` (derruba nós isolados) | `openssl rand -hex 24` |
| PIN do HSM | — | `MAGICDNS_GATEWAY_PKCS11_PIN` | chaves DNSSEC no HSM (opcional) | do HSM |
| Reverb | `REVERB_APP_KEY/SECRET` | — | WebSocket | aleatórios |

Ordem (o Helm faz o mesmo com init containers e retries):

1. **PostgreSQL e Redis** no ar. Crie o banco e, para o gateway, uma role de login com o mínimo necessário:
   `CREATE ROLE magicdns_gateway LOGIN PASSWORD '…' IN ROLE magicdns_gateway_ro;` (a role `magicdns_gateway_ro`
   e seus GRANTs nascem nas migrações). O gateway também faz `LISTEN`; sem essa role, ele usa as credenciais do Laravel.
2. **Control Plane:** `migrate --force`, depois os papéis (`php artisan db:seed --class='Modules\Core\Database\Seeders\CoreDatabaseSeeder' --force`,
   repetido a cada upgrade para criar permissões novas; o papel `migrate` da imagem já faz os dois); primeiro usuário:
   `php artisan magicdns:user:create --role=admin`.
3. **Gateway:** no start pede o próprio certificado ao Control Plane (`/internal/v1/certificates/gateway`) e grava
   `cert.pem`, `key.pem` e `ca.pem` em `MAGICDNS_GATEWAY_TLS_DIR`. Variáveis: `MAGICDNS_GATEWAY_DATABASE_URL`,
   `_CONTROL_PLANE_URL`, `_INTERNAL_SECRET`, `_SECRETS_KEY`, `_NATS_URL`, `_NATS_PASSWORD`, `_HOSTNAMES` (SANs:
   todos os nomes pelos quais os nós chegam ao gateway), `_LISTEN` (imagem: `0.0.0.0:50051`), `_NATS_ISSUER_SEED`,
   `_NATS_SYS_USER`/`_NATS_SYS_PASSWORD` (auth callout, passo 4) e, opcionais, os da §4.1.
4. **NATS:** certificado de servidor emitido pela mesma CA:
   `magic-dns-gateway issue-cert nats <dir> <nomes do NATS…>` (só precisa de `_CONTROL_PLANE_URL` e
   `_INTERNAL_SECRET`); `nats.conf` com `verify: true` (mTLS) como em `deploy/dev/nats/nats.conf`. **NATS ≥ 2.10**:
   contas `MAGICDNS` (usuário `gateway`) e `SYS` (usuário `gateway-sys`, `system_account: SYS`) e
   `authorization { auth_callout { issuer: <chave pública A…>, auth_users: [gateway, gateway-sys], account: MAGICDNS } }`.
   `magic-dns-gateway nats-issuer` imprime a semente (`SA…`, vai para `MAGICDNS_GATEWAY_NATS_ISSUER_SEED`) e a chave
   pública. Os nós entram só com o certificado de nó: o gateway responde o callout (docs/07 §4) — sem o gateway no
   ar, nós novos não conectam ao NATS (os já conectados seguem até o JWT de 300 s expirar e reconciliam por gRPC).
5. **CA para os nós:** o `ca.pem` (público) sai de qualquer `issue-cert` ou do diretório TLS do gateway. Os nós
   precisam dele **antes** do registro (sem TOFU).
6. **Nós:** token de uso único em Topologia → Adicionar nó (15 min), `magic-dnsd --register <token>` como o
   usuário do serviço, depois o serviço. Nó perdido: remova na Topologia e registre de novo.

### 4.1 Banco do gateway, query logs e HSM (Onda 12)

- **Banco** (decisão 8-7b): `MAGICDNS_GATEWAY_DATABASE_URL` aceita `postgres://`, `mysql://` ou `sqlite:` (mesmo banco
  do Control Plane). No PostgreSQL o gateway usa `LISTEN/NOTIFY` e `COPY`; no MySQL/SQLite compara revisões a cada
  ~1 s (deltas chegam aos nós com até ~1 s a mais) e grava com `INSERT` em lotes.
- **Query logs**: `MAGICDNS_GATEWAY_QUERY_LOG_SINK=postgres` (padrão) ou `timescale` com
  `MAGICDNS_GATEWAY_TIMESCALE_URL=postgres://…` (hypertable criada por `php artisan magicdns:timescale:install`,
  compressão após 2 dias — decisão 8-14). TimescaleDB exige PostgreSQL como banco principal (o Live Tail continua
  no `pg_notify` do banco do Control Plane). Dev: perfil `timescale` de `deploy/dev/drivers.compose.yaml`.
- **HSM PKCS#11** (decisão 8-5): `MAGICDNS_GATEWAY_PKCS11_MODULE` (ex.: `/usr/lib/softhsm/libsofthsm2.so`),
  `_TOKEN` (rótulo do token) e `_PIN`. Chaves com `storage = pkcs11` são achadas pelo `CKA_LABEL` e assinam no HSM
  (ECDSA P-256/P-384, Ed25519, RSA/SHA-256). A imagem distroless do gateway não traz módulos PKCS#11: monte o
  do fabricante (e as bibliotecas de que ele depende) ou derive a imagem.
- **KSK offline**: chave pública do KSK no Control Plane sem chave privada; o RRSIG do DNSKEY assinado fora é
  importado e publicado pelo gateway até expirar (reimporte antes da validade).

Tráfego interno gateway → Laravel é HTTP com HMAC (docs/07 §1): mantenha-o na rede privada do cluster
(as NetworkPolicies do chart, §5.1, ou malha com mTLS) e fora do ingress (§5.2); HTTPS interno ainda não é
suportado pelo gateway com CA própria.

## 5. Kubernetes (Helm)

```bash
cd deploy/helm/magicdns && helm dependency build     # só necessário para os subcharts opcionais
helm install magicdns . -n magicdns --create-namespace -f meus-valores.yaml --timeout 15m
```

O chart (`deploy/helm/magicdns`) cria:

- **Control Plane:** Deployments `web` (init `migrate --isolated`; probes em `/up`), `horizon`, `reverb`,
  `scheduler` e `telemetry-live` (os dois últimos com 1 réplica e `Recreate`); Services `web` e `reverb`; Ingress
  opcional (`/app` e `/apps` → Reverb, `/` → web; `/internal` e `/metrics` bloqueados, §5.2); PodDisruptionBudget
  `maxUnavailable: 1` no `web` com mais de 1 réplica.
- **Gateway:** Deployment (1 réplica: um publicador de deltas por instalação) + Service; certificado emitido no
  start com SANs do Service.
- **NATS:** StatefulSet com `nats.conf` (mTLS, usuário `gateway` com senha do Secret via variável de ambiente,
  `no_auth_user: node`); o init `issue-cert` emite o certificado a cada start. Só a porta 4222 sai no Service; o
  monitor HTTP (:8222, sem autenticação) escuta só em `127.0.0.1` e as probes usam `wget` via `exec`.
- **CA para os nós:** `internalCA.certificate` (PEM) ou, vazio, um Job pós-instalação (`issue-cert` + `kubectl`)
  cria o ConfigMap `<release>-internal-ca` (§5.4).
- **Nós:** `DaemonSet` (padrão; `hostPath` para o LMDB, init `data-owner` ajusta o dono) ou `StatefulSet`
  (`volumeClaimTemplates`). O init `bootstrap` (imagem `-bootstrap`) gera a config com o nome do nó
  (DaemonSet: nome do nó do Kubernetes; StatefulSet: nome do pod; + `nodes.nameSuffix`) e, se ainda não há
  identidade no volume, registra com o token da chave `<nome do nó>` do Secret `nodes.registrationSecret`.
  Sem token, o pod fica em `Init` com a instrução no log; ao gravar o token no Secret, o próximo retry registra.
  `hostNetwork` opcional (com `dnsPolicy: ClusterFirstWithHostNet`). `nodes.unprivilegedPorts` troca a file
  capability pelo sysctl de portas sem privilégio (§3.1). StatefulSet com mais de 1 réplica ganha
  PodDisruptionBudget `maxUnavailable: 1` (o `kubectl drain` não despeja pods de DaemonSet).
- **Dados:** PostgreSQL/Redis externos por padrão (`database.*`, `redisConfig.*`); `postgresql.enabled` /
  `redis.enabled` ligam os subcharts Bitnami (conveniência para laboratório). A Bitnami só publica `latest` no
  catálogo gratuito: o chart fixa as imagens por digest (`postgresql.image.digest`, `redis.image.digest`, §9) e
  desliga as NetworkPolicies dos subcharts (que aceitam qualquer origem) em favor das do chart (§5.1).
- **Segredos:** `secrets.existingSecret` (recomendado: Sealed/External Secrets) ou geração automática na
  instalação, preservada em upgrades e com `helm.sh/resource-policy: keep`. **Copie a KEK e o APP_KEY para fora do
  cluster logo após instalar** (§7). **ArgoCD/Flux/`helm template`: `existingSecret` é obrigatório** — sem acesso
  ao cluster o `lookup` volta vazio e cada sync geraria KEK e `APP_KEY` novos, deixando ilegíveis as chaves
  DNSSEC/TSIG/TLS e a CA interna. Rotação e reinício dos pods: §5.5.
- **Prometheus:** `serviceMonitor.enabled` (+ `nodes.metrics.enabled` para `/metrics` dos nós;
  `serviceMonitor.controlPlane` com `secrets.metricsToken` para o do Control Plane).

Nós fora do cluster: exponha `gateway.service` e `nats.service` (LoadBalancer) e inclua os nomes públicos em
`gateway.extraHostnames` / `nats.extraHostnames` (SANs dos certificados).

**Endurecimento dos pods** (todos): `seccompProfile: RuntimeDefault`, `runAsNonRoot`, `capabilities: {drop: [ALL]}`
(+ `NET_BIND_SERVICE` só no `magic-dnsd` padrão), `allowPrivilegeEscalation: false` (exceto o `magic-dnsd` padrão,
§3.1), `readOnlyRootFilesystem: true` em todos os containers (Control Plane com `emptyDir` nos caminhos graváveis,
§3.2) e `automountServiceAccountToken: false` em todos os pods exceto o Job da CA. Requests/limits de memória em
todos os containers, inclusive inits (`initResources`; o `migrate` usa os do `web`). Sem limite de CPU por padrão
(throttling do CFS piora a latência do DNS e do Octane); defina `limits.cpu` se a sua política exigir. Exceção
conhecida: o init `data-owner` do DaemonSet roda como root com `CHOWN`/`FOWNER` para ajustar o dono do `hostPath`.

### 5.1 NetworkPolicies

`networkPolicy.enabled` (padrão `false` na série 0.12.x, para um `helm upgrade` não cortar fluxos existentes) cria, quando
ligado — antes de ligar, ajuste `networkPolicy.ingressController` ao seu ingress, `networkPolicy.prometheus` ao namespace do
Prometheus e `networkPolicy.nodesExtraEgress` aos forwarders, masters de secundárias e coletor DNSTap fora de 53/853/443:

| Pod | Entrada permitida | Saída |
|---|---|---|
| `web` (:8000) | `networkPolicy.ingressController`; gateway, NATS (init `issue-cert`) e Job da CA (`/internal/v1`); `networkPolicy.prometheus` com `serviceMonitor.controlPlane`. `controlPlane.service.type` ≠ `ClusterIP` ⇒ qualquer origem | livre (PostgreSQL, Redis, ACME, drivers, notificações) |
| `reverb` (:8080) | ingress controller; papéis do Control Plane (API HTTP do Reverb) | livre |
| `horizon`, `scheduler`, `telemetry-live`, Job da CA | nenhuma | livre (o Job precisa do kube-apiserver) |
| `gateway` (:50051) | nós (`dnsd`); `gateway.service.type` ≠ `ClusterIP` ou `nodes.hostNetwork` ⇒ qualquer origem (gRPC TLS) | livre (PostgreSQL) |
| `nats` (:4222) | gateway e nós; `nats.service.type` ≠ `ClusterIP` ou `nodes.hostNetwork` ⇒ qualquer origem (mTLS) | só DNS (53) e `web:8000` |
| `dnsd` | DNS 53 UDP/TCP (+ 853/443 com TLS) de qualquer origem; métricas de `networkPolicy.prometheus` | DNS/DoT/DoH (53, 853, 443) para qualquer destino, gateway :50051, NATS :4222 (externo: porta de `nats.externalUrl`) e `networkPolicy.nodesExtraEgress` |
| PostgreSQL / Redis (subcharts) | só papéis do Control Plane (+ gateway no PostgreSQL) | — |

- **Ingress controller:** ajuste `networkPolicy.ingressController` ao seu (padrão: namespace `ingress-nginx`, pods
  `app.kubernetes.io/name: ingress-nginx`; exemplo de Traefik nos `values.yaml`). Lista vazia ⇒ nenhuma origem
  externa chega ao `web`/`reverb`.
- **PostgreSQL/Redis externos:** NetworkPolicy não protege o destino fora do cluster. Os pods que não devem falar
  com eles (NATS, nós) já têm saída restrita por porta; restrinja o servidor de banco/Redis ao CIDR dos pods (ou
  IPs de egress) do Control Plane/gateway (firewall, `pg_hba.conf`, security group).
- **Probes do kubelet** vêm do próprio nó e são sempre permitidas pela especificação. **Pods com `hostNetwork`**
  (nós com `nodes.hostNetwork`) não são cobertos por NetworkPolicy; por isso gateway/NATS abrem a porta para
  qualquer origem nesse modo (a proteção é o TLS/mTLS).
- Requer um CNI que implemente NetworkPolicy (Calico, Cilium, Antrea…); no kindnet/flannel puro as regras são
  ignoradas sem aviso.
- Saída do nó por porta: forwarders/dnstap em portas fora de 53/853/443 entram em `networkPolicy.nodesExtraEgress`
  (formato `NetworkPolicyEgressRule`, ex.: `[{ to: [{ ipBlock: { cidr: 10.0.0.10/32 } }], ports: [{ port: 6000 }] }]`).

### 5.2 Ingress: `/internal` e `/metrics` fora da Internet

O Ingress publica `/` → `web` e `/app`, `/apps` → Reverb (WebSocket do navegador e API HTTP do Reverb, usada pelo
Laravel quando `REVERB_HOST` é o host público). A API interna `/internal/v1` (HMAC, gateway → Laravel) e o
`/metrics` (Bearer) não devem sair: o chart cria um segundo Ingress `<release>-blocked` com os prefixos `/internal`
e `/metrics` (o prefixo mais longo vence o `/`) e o bloqueio do controller escolhido em `ingress.controller`:

| `ingress.controller` | Bloqueio | Requisito |
|---|---|---|
| `nginx` (padrão) | `nginx.ingress.kubernetes.io/denylist-source-range: 0.0.0.0/0,::/0` ⇒ 403 | ingress-nginx com `denylist-source-range` |
| `traefik` | Middleware `ipAllowList` só `127.0.0.1/32` (IP remoto da conexão) ⇒ 403 | Traefik v3, CRDs `traefik.io/v1alpha1` |
| `none` | nenhum (o NOTES avisa) | bloqueie no seu controller/gateway |

- Os dois mecanismos olham o IP da conexão, nunca o `X-Forwarded-For`: não há como forjar a origem.
- O Ingress extra reaproveita `className`, `tls` e as anotações do principal, exceto `cert-manager.io/*` (um único
  Certificate por Secret) e `router.middlewares` do Traefik.
- Confira depois do deploy (403 esperado nos dois; `/up` e `/app/<chave>` seguem 200/101):

  ```bash
  curl -s -o /dev/null -w '%{http_code}\n' https://magicdns.example.com/internal/v1/nodes/heartbeat
  curl -s -o /dev/null -w '%{http_code}\n' https://magicdns.example.com/metrics
  ```

- Com `controlPlane.service.type` `LoadBalancer`/`NodePort` o Service `web` fica exposto sem esse filtro: prefira
  sempre o Ingress. O HMAC continua sendo o controle de acesso real da API interna; o bloqueio reduz superfície.

### 5.3 seccomp e io_uring

Todos os pods usam `seccompProfile: RuntimeDefault`. O perfil padrão dos runtimes atuais (o do Docker desde a 25;
confira o do seu containerd/CRI-O) **recusa** `io_uring_setup`, `io_uring_enter` e `io_uring_register`; o
`magic-dnsd` detecta e cai para epoll (aviso no log). Os binários estáticos nem têm a feature (§1), então só um build glibc com `--features io-uring` e
`nodes.config.ioUring: true` precisa de perfil próprio:

1. Parta do perfil padrão do seu runtime (ex.: `profiles/seccomp/default.json` do moby, ou o JSON gerado pelo
   containerd/CRI-O da versão em uso) e acrescente os três nomes a uma regra `SCMP_ACT_ALLOW`:

   ```json
   { "names": ["io_uring_setup", "io_uring_enter", "io_uring_register"], "action": "SCMP_ACT_ALLOW" }
   ```

2. Instale-o em cada nó em `<raiz do kubelet>/seccomp/magic-dnsd-io-uring.json` (padrão
   `/var/lib/kubelet/seccomp/`) ou distribua com o Security Profiles Operator.
3. Valores: `nodes.podSecurityContext.seccompProfile: { type: Localhost, localhostProfile: magic-dnsd-io-uring.json }`.

Nunca use `Unconfined` para isso. Podman/Docker fora do Kubernetes: `--security-opt seccomp=<perfil>.json`. No
benchmark local o io_uring foi mais lento que epoll (docs/06, Onda 11): só vale com medição no seu hardware.

### 5.4 Job da CA: RBAC e ciclo de vida do ConfigMap

- ServiceAccount, Role e RoleBinding são hooks `post-install,post-upgrade` com `before-hook-creation,hook-succeeded`:
  existem só durante o Job e somem quando ele termina com sucesso (em falha, ficam até o próximo upgrade, que os
  recria). A Role dá `get` **só** no ConfigMap `<release>-internal-ca` (`resourceNames`) e `create` em
  ConfigMaps (o Kubernetes não restringe `create` por nome).
- O token da ServiceAccount é montado (volume projetado, 1 h) só no container `publish` (`kubectl`); o init
  `issue-cert`, que fala com o Control Plane, não o vê.
- **ConfigMap:** criado pelo Job, **fora do release** do Helm. O Job só cria (se já existe, não toca), então:
  sobrevive a `helm upgrade` e a `helm uninstall`; não muda enquanto a CA interna for a mesma (validade de 10 anos);
  numa reinstalação com **banco novo** (CA nova) apague-o antes (`kubectl delete configmap <release>-internal-ca`),
  senão os nós recusam o gateway/NATS da CA nova. Para ter o ConfigMap gerenciado pelo Helm, informe
  `internalCA.certificate` (PEM) ou `internalCA.existingConfigMap`.
- Não use `helm install --wait` com a CA gerada pelo Job (os nós montam o ConfigMap que só nasce no hook).

### 5.5 Segredos: rotação e reinício dos pods

- **Secret gerado pelo chart:** os pods do Control Plane, gateway e NATS levam a anotação `checksum/secret`
  (hash das entradas do Secret nos valores); mudar `secrets.*`, `database.password`, `redisConfig.password` etc.
  num `helm upgrade` reinicia esses pods. As chaves geradas na instalação nunca mudam depois (são preservadas).
- **`existingSecret`:** o chart não vê o conteúdo. Instale o [Stakater Reloader](https://github.com/stakater/Reloader)
  e use `secrets.reloader: true` (anota os workloads com `secret.reloader.stakater.com/reload: <Secret>`), ou faça
  `kubectl rollout restart deploy,sts -l app.kubernetes.io/instance=<release>` após a rotação.
- Tokens de registro dos nós (`<release>-node-tokens`) não reiniciam nada: o init `bootstrap` relê o Secret a cada
  retry, e reiniciar todos os nós ao cadastrar um novo seria pior.
- ConfigMaps do chart (`<release>-env`, config do `magic-dnsd`, `nats.conf`) já têm `checksum/*` próprios.

## 6. Anycast com MetalLB (BGP)

O Service `<release>-dns` é `LoadBalancer` com UDP e TCP 53 (+ 853 TCP/UDP e 443 TCP/UDP com
`nodes.config.tls.enabled`) e `externalTrafficPolicy: Local`:

- **Mesmo IP em todos os nós:** o MetalLB em modo BGP anuncia o IP do Service a partir de **cada nó do Kubernetes
  que tem um pod `magic-dnsd` pronto**; os roteadores fazem ECMP/menor custo, e cada site responde pelo IP anycast.
- **`Local` é obrigatório:** mantém o IP real do cliente (ACL, recursão por `allow`, RRL, query logs, políticas
  por CIDR) e evita um salto extra entre nós. Pod não pronto ⇒ o nó para de anunciar ⇒ o tráfego converge para
  outro site (failover pela própria rota).

```yaml
# MetalLB (metallb.io/v1beta1 e v1beta2)
apiVersion: metallb.io/v1beta1
kind: IPAddressPool
metadata: { name: anycast, namespace: metallb-system }
spec:
  addresses: ["192.0.2.53/32", "2001:db8:53::53/128"]
  autoAssign: false
---
apiVersion: metallb.io/v1beta2
kind: BGPPeer
metadata: { name: tor-a, namespace: metallb-system }
spec: { myASN: 64512, peerASN: 64500, peerAddress: 10.0.0.1, bfdProfile: fast }   # um por roteador/ToR
---
apiVersion: metallb.io/v1beta1
kind: BFDProfile
metadata: { name: fast, namespace: metallb-system }
spec: { receiveInterval: 300, transmitInterval: 300 }
---
apiVersion: metallb.io/v1beta1
kind: BGPAdvertisement
metadata: { name: anycast, namespace: metallb-system }
spec:
  ipAddressPools: [anycast]
  aggregationLength: 32
  aggregationLengthV6: 128
```

```yaml
# valores do chart
dnsService:
  externalTrafficPolicy: Local
  annotations:
    metallb.io/address-pool: anycast
    metallb.io/loadBalancerIPs: 192.0.2.53,2001:db8:53::53
  ipFamilyPolicy: PreferDualStack
nodes:
  config: { listen: ["0.0.0.0:53", "[::]:53"] }
```

- Cadastre o IP anycast no cluster (Topologia) para documentação/glue; os NS da zona apontam para ele.
- BFD encurta a retirada da rota para < 1 s quando o nó cai; sem BFD, vale o hold time do BGP.
- Com `hostNetwork: true` o MetalLB continua anunciando o IP do Service; o pod também atende no IP do nó.
- Bare metal sem Kubernetes: o mesmo desenho com BIRD/FRR em cada servidor anunciando o /32 e retirando-o
  quando `magic-dns-cli status --quiet` falhar.

## 7. Backup e restauração

| O quê | Como | Crítico? |
|---|---|---|
| PostgreSQL | `pg_dump -Fc magicdns` agendado (ou `spatie/laravel-backup` já instalado), WAL/PITR no serviço gerenciado | sim: zonas, revisões, usuários, CA, chaves cifradas |
| KEK (`MAGICDNS_SECRETS_KEY`) | cofre fora do cluster, separado do dump | **sim**: sem ela, chaves DNSSEC/TSIG/TLS do dump são irrecuperáveis (rotacionar DNSSEC = novo DS no registro) |
| `APP_KEY` | cofre, junto da KEK | **sim**: chave da CA interna (todos os nós precisariam de novo registro), ACME, credenciais de drivers |
| `MAGICDNS_INTERNAL_SECRET`, senha do NATS | cofre | não (troque e reinicie gateway/NATS) |
| LMDB dos nós | não precisa: o nó ressincroniza por snapshot | — |
| Redis | não precisa (filas, cache, sessões) | — |

Restauração: PostgreSQL → Secret com os mesmos `APP_KEY` e KEK → Control Plane → gateway → NATS → nós (que
seguem respondendo pelo LMDB local durante todo o processo, ADR-002).

## 8. Atualizações e reinício sem downtime

- **Control Plane:** rolling update dos Deployments; as migrações rodam antes (init com `--isolated`). Migrações
  devem ser compatíveis com a versão anterior durante o rollout. Quedas do Control Plane não afetam a resolução.
- **Gateway/NATS:** reinício curto; os nós seguem respondendo do LMDB e reconciliam (polling de 5 s sem NATS).
- **Nós (systemd):** `magic-dnsd@blue`/`@green` + `magic-dnsd-reload` (`magicdns-core/process/`). O script sobe a
  outra instância com a mesma configuração (todos os listeners — UDP, TCP, DoT, DoH, DoQ, métricas — usam
  `SO_REUSEPORT`), espera a nova responder no socket de administração, para a antiga (SIGTERM → dreno de 2 s) e
  troca a instância habilitada no boot. Config inválida ⇒ a nova sai, o script a para e a antiga segue (exit 1).
  Validado aqui com carga UDP contínua: 2 trocas, 3.654 consultas respondidas e 0 perdidas (loopback, sem systemd).
- **Nós (Kubernetes):** `RollingUpdate` com `maxUnavailable: 1`; com anycast, o nó sem pod pronto retira a rota e
  o tráfego vai para os outros sites. Pods não fazem sobreposição blue/green. Manutenção de nós do cluster: o PDB
  (StatefulSet com > 1 réplica, e o do `web`) limita o `kubectl drain` a um pod por vez.

Limites do reinício sem downtime:

- Pacotes já enfileirados no socket da instância antiga quando ela fecha podem ser perdidos (o kernel descarta o
  buffer do socket); durante a sobreposição o kernel divide os pacotes entre as duas instâncias.
- Conexões TCP/DoT/DoH/DoQ abertas na antiga são encerradas após o dreno de 2 s; os clientes reconectam.
- O socket de administração passa para a nova instância assim que ela sobe (CLI/TUI passam a falar com ela).
- Cache recursivo, contadores e a fila de telemetria em memória não migram (cache frio por alguns segundos;
  até ~1 s de query logs da antiga pode se perder).
- As duas instâncias compartilham o LMDB (multiprocesso) e a identidade do nó por alguns segundos (heartbeats
  duplicados, inofensivos).
- `SO_REUSEPORT` exige o mesmo usuário nas duas instâncias (ambas `magic-dns`).

## 9. Imagens fixadas e atualização

Toda imagem de terceiros é referenciada como `repositório:versão@sha256:<digest do índice multi-arch>` (o digest
manda; a versão é para leitura humana). Um lugar por artefato:

| Onde | Imagem | Versão |
|---|---|---|
| `deploy/images/control-plane/Containerfile` (`ARG FRANKENPHP_IMAGE`) | `docker.io/dunglas/frankenphp` | `1.13.6-php8.4.28-bookworm` |
| idem (`ARG COMPOSER_IMAGE`) | `docker.io/library/composer` | `2.11.2` |
| idem (`ARG NODE_IMAGE`) | `docker.io/library/node` | `22.23.5-alpine3.24` |
| `deploy/images/magic-dnsd/Containerfile` e `magic-dns-gateway/Containerfile` (`ARG DEBIAN_IMAGE`, `ARG DISTROLESS_IMAGE`) | `debian` / `gcr.io/distroless/static-debian12` | `bookworm-20261104-slim` / `nonroot` |
| `deploy/images/magic-dnsd/Containerfile` (`ARG BUSYBOX_IMAGE`) | `docker.io/library/busybox` | `1.37.0-musl` |
| `deploy/build/static.sh` (`BUILDER_IMAGE`, ou `MAGICDNS_BUILDER_IMAGE`) | `ghcr.io/rust-cross/cargo-zigbuild` | `0.24.1` |
| `deploy/helm/magicdns/values.yaml` (`images.nats`, `images.kubectl`) | `nats`, `alpine/kubectl` | `2.12.15-alpine3.22`, `1.37.1` |
| idem (`postgresql.image`, `redis.image`) | `bitnami/postgresql`, `bitnami/redis` | `latest` = 18.7.0 / 8.10.3 (só digest) |

As imagens `magicdns/*` são suas: depois do push, grave o digest em `images.<x>.digest` (o chart monta
`repo:tag@digest`). Os `ARG` aceitam `--build-arg` para testar outra base sem editar o arquivo.

Procedimento para atualizar uma imagem (sem `sudo`, só podman):

```bash
podman search --list-tags --limit 5000 docker.io/library/nats --format '{{.Tag}}' | grep '^2\.12\.' | sort -V | tail
ref=docker.io/library/nats:2.12.16-alpine3.22                     # nova versão escolhida
podman run --rm quay.io/skopeo/stable inspect --raw "docker://$ref" | sha256sum   # digest do índice (multi-arch)
# Bitnami (só latest): a versão vem do label
podman run --rm quay.io/skopeo/stable inspect --override-os linux --override-arch amd64 \
  docker://docker.io/bitnami/postgresql:latest --format '{{index .Labels "org.opencontainers.image.version"}}'
grep -rn '@sha256:' deploy/images deploy/build deploy/helm/magicdns/values.yaml     # todos os pontos fixados
```

Troque versão e digest juntos no único lugar da tabela, reconstrua as imagens/rode `helm template`, e registre no
CHANGELOG. Use o digest do **índice** (`inspect --raw` + `sha256sum`), não o de uma arquitetura, para manter os
builds `--platform linux/amd64,linux/arm64`. Fora deste esquema: pacotes do `apt-get` (só `libcap2-bin`, no
estágio de build), extensões PECL baixadas pelo `install-php-extensions` e o toolchain Rust do builder
(`rust-toolchain.toml` = `stable`); dependências Composer/npm/Cargo seguem os lockfiles.

## Proxies e TLS no ingress

Atrás de um ingress ou balanceador que termina TLS, defina `TRUSTED_PROXIES` (IPs/CIDRs separados por vírgula, ou `*`)
para o Control Plane respeitar `X-Forwarded-Proto`/`Host` e gerar URLs `https://`. No Helm é `controlPlane.trustedProxies`
(padrão vazio: informe o CIDR dos pods do ingress controller). **Não use `*`** se algo além do ingress alcança o
Service `web` (outros pods, `NodePort`/`LoadBalancer`): um `X-Forwarded-For` forjado burlaria o limite de
tentativas de login e os limites de taxa por IP, e falsificaria IPs na auditoria. Vazio = nenhum proxy confiável (acesso direto).

## Limites conhecidos (revisão da Onda 11)

- **Reload interrompido:** o `magic-dnsd-reload` para a instância nova se for interrompido (`trap`) e recusa rodar
  com as duas ativas. Se a nova falhar **depois** de assumir o socket de administração, a antiga continua
  atendendo DNS mas sem admin: `magic-dns-cli status` falha — se esse comando retira a rota anycast (BIRD/FRR),
  rode `systemctl restart magic-dnsd@<ativa>` antes de devolver a rota.
- **Worker UDP parado:** um worker que termina ou entra em panic encerra o processo (código 70) para o supervisor
  reiniciar — o nó nunca fica surdo em UDP com TCP/admin no ar.
- **Helm:** não use `helm install --wait` com a CA gerada por Job (os nós montam o ConfigMap criado pelo hook);
  o Job roda em `post-install` e `post-upgrade` (idempotente). O ConfigMap criado pelo Job sobrevive ao
  `helm uninstall`: apague-o numa reinstalação com banco novo (§5.4).
- **Rodada de hardening (pós-0.12.0):** NetworkPolicies, bloqueio de `/internal`/`/metrics` no ingress, seccomp,
  root somente leitura e imagens por digest foram validados com `helm lint`/`helm template`/kubeconform e podman;
  falta validar em cluster real (CNI com NetworkPolicy, ingress-nginx/Traefik reais, PSA `restricted`).
