# Deploy do MagicDNS (Onda 11)

Guia de implantação: binários estáticos, imagens de container, Kubernetes/Helm, Anycast, ordem de
bootstrap de segredos/CA, backup e atualizações sem downtime. Complementa ADR-001/002/008, docs/07
(contrato interno) e docs/12 (segredos).

| Peça | Artefato | Onde roda |
|---|---|---|
| Control Plane (Laravel) | imagem `control-plane` (FrankenPHP + Octane) | papéis `web`, `horizon`, `reverb`, `scheduler`, `telemetry-live` |
| Gateway gRPC | binário/imagem `magic-dns-gateway` | junto do Control Plane (lê o PostgreSQL) |
| NATS | `nats:2` oficial, TLS + mTLS com a CA interna | junto do Control Plane |
| Nós | binário/imagem `magic-dnsd` (+ `magic-dns-cli`, `magic-dns-tui`) | bare metal (systemd), container ou Kubernetes |
| PostgreSQL 18 / Redis | externos (recomendado) ou subcharts Bitnami | — |

## 1. Binários estáticos (Linux x86_64 e ARM64)

```bash
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
uv tool install cargo-zigbuild --with ziglang      # ou: pip install --user cargo-zigbuild ziglang (sem sudo)
deploy/build/static.sh                              # x86_64 + aarch64; ou: deploy/build/static.sh x86_64
MAGICDNS_BUILD_PODMAN=1 deploy/build/static.sh      # sem toolchain local: builder ghcr.io/rust-cross/cargo-zigbuild
```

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
podman build --format docker -f deploy/images/magic-dns-gateway/Containerfile -t magicdns/magic-dns-gateway:0.12.0 .
podman build --format docker -f deploy/images/control-plane/Containerfile -t magicdns/control-plane:0.12.0 \
  --build-arg VITE_REVERB_APP_KEY=<REVERB_APP_KEY> --build-arg VITE_REVERB_HOST=dns.exemplo.com .
# multi-arch: --platform linux/amd64,linux/arm64 --manifest <nome> (precisa de dist/linux-arm64/)
```

| Imagem | Base | Usuário | Saúde |
|---|---|---|---|
| `magic-dnsd` | `distroless/static-debian12:nonroot` | 65532 | `magic-dns-cli status --quiet` (socket de administração) |
| `magic-dnsd:*-bootstrap` | `busybox:musl` | 65532 | init do Kubernetes (§5) |
| `magic-dns-gateway` | `distroless/static-debian12:nonroot` | 65532 | porta TLS 50051 (sem shell na imagem) |
| `control-plane` | `dunglas/frankenphp:1-php8.4` | 10001 | `GET /up` (só o papel `web`) |

### 3.1 magic-dnsd na porta 53 sem root

O binário leva a file capability `cap_net_bind_service=+ep`; o processo roda como 65532. Requisitos:

- `NET_BIND_SERVICE` no conjunto de capabilities do container (padrão do Docker/Podman). Com ela removida, o
  `exec` falha com `Operation not permitted` (comportamento esperado de binário com capability efetiva).
- Kubernetes: `capabilities: {drop: [ALL], add: [NET_BIND_SERVICE]}` e **`allowPrivilegeEscalation: true`** — o
  `no_new_privs` faz o kernel ignorar file capabilities. Alternativa sem capability (pods sem `hostNetwork`):
  sysctl `net.ipv4.ip_unprivileged_port_start=0` no pod.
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
| `migrate` | `migrate --force` (aceita `--isolated`) | Job/init |
| `artisan …` | qualquer comando | — |

- Os papéis de longa duração fazem `config:cache`, `route:cache` e `event:cache` no start (o ambiente vem de
  variáveis). Configuração: as mesmas chaves do `.env.example` como variáveis de ambiente.
- Reverb no navegador: `VITE_REVERB_*` entra **na build** dos assets (`--build-arg`). Sem chave, o Live Tail
  cai para polling de 5 s (docs/11). O servidor usa `REVERB_HOST/PORT/SCHEME` — aponte para o mesmo host
  público que o navegador usa, pois o CSP libera o WebSocket a partir deles.
- **Atrás de proxy/ingress com TLS:** defina `TRUSTED_PROXIES` com os IPs/CIDRs do proxy (seção final, "Proxies e
  TLS no ingress"); sem isso redirecionamentos e URLs saem em `http://`.

## 4. Segredos, CA interna e ordem de bootstrap

| Segredo | Laravel | Gateway | Protege | Gerar |
|---|---|---|---|---|
| `APP_KEY` | `APP_KEY` | — | chave privada da CA interna, conta ACME, credenciais de drivers, canais de notificação, sessões | `php artisan key:generate --show` |
| KEK | `MAGICDNS_SECRETS_KEY` | `MAGICDNS_GATEWAY_SECRETS_KEY` | chaves DNSSEC, TSIG e TLS (AES-256-GCM, docs/12 §1) | `openssl rand -base64 32` |
| HMAC interno | `MAGICDNS_INTERNAL_SECRET` | `MAGICDNS_GATEWAY_INTERNAL_SECRET` | API `/internal/v1` (emissão de certificados, registro, heartbeat) | `openssl rand -hex 32` |
| NATS | — | `MAGICDNS_GATEWAY_NATS_PASSWORD` | publicação no NATS (usuário `gateway`) | `openssl rand -hex 24` |
| Reverb | `REVERB_APP_KEY/SECRET` | — | WebSocket | aleatórios |

Ordem (o Helm faz o mesmo com init containers e retries):

1. **PostgreSQL e Redis** no ar. Crie o banco e, para o gateway, uma role de login com o mínimo necessário:
   `CREATE ROLE magicdns_gateway LOGIN PASSWORD '…' IN ROLE magicdns_gateway_ro;` (a role `magicdns_gateway_ro`
   e seus GRANTs nascem nas migrações). O gateway também faz `LISTEN`; sem essa role, ele usa as credenciais do Laravel.
2. **Control Plane:** `migrate --force`, depois os papéis; primeiro usuário:
   `php artisan magicdns:user:create --role=admin`.
3. **Gateway:** no start pede o próprio certificado ao Control Plane (`/internal/v1/certificates/gateway`) e grava
   `cert.pem`, `key.pem` e `ca.pem` em `MAGICDNS_GATEWAY_TLS_DIR`. Variáveis: `MAGICDNS_GATEWAY_DATABASE_URL`,
   `_CONTROL_PLANE_URL`, `_INTERNAL_SECRET`, `_SECRETS_KEY`, `_NATS_URL`, `_NATS_PASSWORD`, `_HOSTNAMES` (SANs:
   todos os nomes pelos quais os nós chegam ao gateway), `_LISTEN` (imagem: `0.0.0.0:50051`).
4. **NATS:** certificado de servidor emitido pela mesma CA:
   `magic-dns-gateway issue-cert nats <dir> <nomes do NATS…>` (só precisa de `_CONTROL_PLANE_URL` e
   `_INTERNAL_SECRET`); `nats.conf` com `verify: true` (mTLS) como em `deploy/dev/nats/nats.conf`.
5. **CA para os nós:** o `ca.pem` (público) sai de qualquer `issue-cert` ou do diretório TLS do gateway. Os nós
   precisam dele **antes** do registro (sem TOFU).
6. **Nós:** token de uso único em Topologia → Adicionar nó (15 min), `magic-dnsd --register <token>` como o
   usuário do serviço, depois o serviço. Nó perdido: remova na Topologia e registre de novo.

Tráfego interno gateway → Laravel é HTTP com HMAC (docs/07 §1): mantenha-o na rede privada do cluster
(NetworkPolicy ou malha com mTLS); HTTPS interno ainda não é suportado pelo gateway com CA própria.

## 5. Kubernetes (Helm)

```bash
cd deploy/helm/magicdns && helm dependency build     # só necessário para os subcharts opcionais
helm install magicdns . -n magicdns --create-namespace -f meus-valores.yaml --timeout 15m
```

O chart (`deploy/helm/magicdns`) cria:

- **Control Plane:** Deployments `web` (init `migrate --isolated`; probes em `/up`), `horizon`, `reverb`,
  `scheduler` e `telemetry-live` (os dois últimos com 1 réplica e `Recreate`); Services `web` e `reverb`; Ingress
  opcional (`/app` e `/apps` → Reverb, `/` → web).
- **Gateway:** Deployment (1 réplica: um publicador de deltas por instalação) + Service; certificado emitido no
  start com SANs do Service.
- **NATS:** StatefulSet com `nats.conf` (mTLS, usuário `gateway` com senha do Secret via variável de ambiente,
  `no_auth_user: node`); o init `issue-cert` emite o certificado a cada start. Só a porta 4222 sai no Service.
- **CA para os nós:** `internalCA.certificate` (PEM) ou, vazio, um Job pós-instalação (`issue-cert` + `kubectl`)
  cria o ConfigMap `<release>-internal-ca`.
- **Nós:** `DaemonSet` (padrão; `hostPath` para o LMDB, init `data-owner` ajusta o dono) ou `StatefulSet`
  (`volumeClaimTemplates`). O init `bootstrap` (imagem `-bootstrap`) gera a config com o nome do nó
  (DaemonSet: nome do nó do Kubernetes; StatefulSet: nome do pod; + `nodes.nameSuffix`) e, se ainda não há
  identidade no volume, registra com o token da chave `<nome do nó>` do Secret `nodes.registrationSecret`.
  Sem token, o pod fica em `Init` com a instrução no log; ao gravar o token no Secret, o próximo retry registra.
  `hostNetwork` opcional (com `dnsPolicy: ClusterFirstWithHostNet`).
- **Dados:** PostgreSQL/Redis externos por padrão (`database.*`, `redisConfig.*`); `postgresql.enabled` /
  `redis.enabled` ligam os subcharts Bitnami (conveniência para laboratório; confira a política de imagens da
  Bitnami no seu registry).
- **Segredos:** `secrets.existingSecret` (recomendado: Sealed/External Secrets) ou geração automática na
  instalação, preservada em upgrades e com `helm.sh/resource-policy: keep`. **Copie a KEK e o APP_KEY para fora do
  cluster logo após instalar** (§7). **ArgoCD/Flux/`helm template`: `existingSecret` é obrigatório** — sem acesso
  ao cluster o `lookup` volta vazio e cada sync geraria KEK e `APP_KEY` novos, deixando ilegíveis as chaves
  DNSSEC/TSIG/TLS e a CA interna.
- **Prometheus:** `serviceMonitor.enabled` (+ `nodes.metrics.enabled` para `/metrics` dos nós;
  `serviceMonitor.controlPlane` com `secrets.metricsToken` para o do Control Plane).

Nós fora do cluster: exponha `gateway.service` e `nats.service` (LoadBalancer) e inclua os nomes públicos em
`gateway.extraHostnames` / `nats.extraHostnames` (SANs dos certificados).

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
  o tráfego vai para os outros sites. Pods não fazem sobreposição blue/green.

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
  `helm uninstall`: apague-o numa reinstalação com banco novo.
