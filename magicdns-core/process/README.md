# process/ — supervisão do `magic-dnsd`

| Arquivo | Destino | Função |
|---|---|---|
| `systemd/magic-dnsd.service` | `/etc/systemd/system/` | serviço com usuário `magic-dns`, `CAP_NET_BIND_SERVICE` e hardening |
| `systemd/magic-dnsd@.service` | `/etc/systemd/system/` | instâncias `blue`/`green` para reinício sem downtime (use no lugar do anterior) |
| `magic-dnsd-reload` | `/usr/sbin/` | relê o TOML a quente (RPC Reload); se precisar reiniciar, sobe a outra instância, espera responder e para a antiga |
| `systemd/magic-dns.sysusers.conf` | `/usr/lib/sysusers.d/magic-dns.conf` | cria o usuário/grupo `magic-dns` |
| `systemd/magic-dns.tmpfiles.conf` | `/usr/lib/tmpfiles.d/magic-dns.conf` | cria `/var/lib/magic-dns` e `/run/magic-dns` do usuário `magic-dns` |
| `magic-dnsd.toml` | `/etc/magic-dns/magic-dnsd.toml` | configuração de produção de exemplo |

Instalação (Linux):

```bash
sudo install -m 0755 magic-dnsd magic-dns-cli magic-dns-tui /usr/bin/
sudo install -D -m 0644 process/systemd/magic-dns.sysusers.conf /usr/lib/sysusers.d/magic-dns.conf
sudo systemd-sysusers
sudo install -D -m 0644 process/systemd/magic-dns.tmpfiles.conf /usr/lib/tmpfiles.d/magic-dns.conf
sudo systemd-tmpfiles --create magic-dns.conf
sudo install -D -m 0640 -g magic-dns process/magic-dnsd.toml /etc/magic-dns/magic-dnsd.toml
sudo install -D -m 0644 ca.pem /etc/magic-dns/ca.pem          # CA interna do Control Plane
sudo install -m 0644 process/systemd/magic-dnsd.service /etc/systemd/system/
# registro (uma vez; só registra e sai), depois o serviço. O token vem do stdin (ou de MAGICDNS_REGISTRATION_TOKEN)
# para não aparecer no `ps`; `--register <token>` continua aceito.
printf '%s\n' "$TOKEN" | sudo -u magic-dns magic-dnsd --config /etc/magic-dns/magic-dnsd.toml --register --token-stdin
sudo systemctl enable --now magic-dnsd
```

Operação:

- Saúde: `magic-dns-cli status --quiet` (exit 0 = daemon respondendo; 3 = socket inacessível).
- Acesso à CLI/TUI local: membros do grupo `magic-dns` (socket `/run/magic-dns/daemon.sock`, modo 0660).
- Mudanças de configuração: `magic-dns-cli reload` (ou SIGHUP) relê o TOML sem reiniciar e lista o que exige reinício (`server.*`, `storage.*`, `admin.*`, `sync.*`, `metrics.*`, `dnstap.*`, `recursion.cache_entries`).
- Binário novo ou mudança que exige reinício: com `magic-dnsd.service`, `systemctl restart magic-dnsd` (SIGTERM encerra de forma limpa; o LMDB local mantém as zonas e o reinício leva milissegundos, com uma janela curta sem resposta).
- Sem downtime (`SO_REUSEPORT` em todos os listeners + dreno de 2 s no SIGTERM):

  ```bash
  sudo install -m 0644 process/systemd/magic-dnsd@.service /etc/systemd/system/
  sudo install -m 0755 process/magic-dnsd-reload /usr/sbin/
  sudo systemctl disable --now magic-dnsd && sudo systemctl enable --now magic-dnsd@blue
  # config editada: reload a quente; só reinicia (blue/green) se alguma mudança exigir
  sudo magic-dnsd-reload
  # /usr/bin/magic-dnsd trocado: direto ao blue/green
  sudo magic-dnsd-reload --restart
  ```

  Procedimento e limites em [docs/15_DEPLOY.md](../../docs/15_DEPLOY.md) §8.
- Recuperar nó perdido: remova o nó na Topologia, gere novo token e rode `--register --token-stdin` de novo.
