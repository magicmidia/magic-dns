<!-- gerado por lib/summarize.py — não editar à mão -->

### Cenário 1 — autoritativo (100k zonas / ~1M registros)

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | max | 225,331 | 0.131 | 2.623 | 2.815 | 3.071 | 1843 | 113.8 (11.8) | 250.6 (12.2) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.111 | 0.155 | 0.211 | 2.751 | 0 | 113.8 (11.8) | 250.6 (12.2) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet6 | max | 270,097 | 0.847 | 2.111 | 2.559 | 3.263 | 1568 | 113.8 (11.8) | 250.7 (12.3) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet6 | rate 50k | 49,999 | 0.111 | 0.159 | 0.187 | 0.655 | 0 | 113.8 (11.8) | 250.7 (12.3) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=false | inet | max | 249,626 | 0.655 | 2.239 | 2.751 | 4.351 | 1732 | 113.9 (12.0) | 250.6 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=false | inet | rate 50k | 49,999 | 0.135 | 0.191 | 0.231 | 0.471 | 0 | 113.9 (12.0) | 250.6 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=false | inet6 | max | 211,482 | 0.335 | 2.687 | 3.135 | 5.119 | 1852 | 113.9 (12.0) | 250.7 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=false | inet6 | rate 50k | 49,999 | 0.143 | 0.207 | 0.247 | 1.087 | 0 | 113.9 (12.0) | 250.7 (12.4) |  |
| magic-dnsd 0.11.0 | workers=2 io_uring=false batch=32 pin=false | inet | max | 127,319 | 1.919 | 2.751 | 3.007 | 3.391 | 1942 | 112.8 (11.0) | 249.5 (11.4) |  |
| magic-dnsd 0.11.0 | workers=2 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.113 | 0.175 | 0.219 | 0.367 | 0 | 112.8 (11.0) | 249.8 (11.8) |  |
| magic-dnsd 0.11.0 | workers=2 io_uring=false batch=32 pin=false | inet6 | max | 118,016 | 1.567 | 3.007 | 3.327 | 3.839 | 1921 | 112.8 (11.0) | 249.9 (11.8) |  |
| magic-dnsd 0.11.0 | workers=2 io_uring=false batch=32 pin=false | inet6 | rate 50k | 49,999 | 0.121 | 0.199 | 0.251 | 0.687 | 0 | 112.8 (11.0) | 249.9 (11.8) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | max | 337,674 | 0.199 | 1.151 | 13.311 | 40.959 | 1440 | 115.4 (13.5) | 252.3 (14.0) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.111 | 0.139 | 0.167 | 1.471 | 0 | 115.4 (13.5) | 252.3 (14.0) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet6 | max | 291,398 | 0.147 | 1.823 | 22.527 | 29.695 | 1555 | 115.4 (13.5) | 252.8 (14.5) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet6 | rate 50k | 49,999 | 0.115 | 0.151 | 0.199 | 3.519 | 0 | 115.4 (13.5) | 252.8 (14.5) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=true batch=32 pin=false | inet | max | 250,705 | 0.271 | 1.631 | 37.887 | 46.079 | 1448 | 116.1 (13.8) | 252.9 (14.2) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=true batch=32 pin=false | inet | rate 50k | 49,999 | 0.147 | 0.195 | 0.235 | 0.591 | 0 | 116.1 (13.8) | 252.9 (14.2) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=true batch=32 pin=false | inet6 | max | 222,784 | 0.287 | 1.919 | 39.935 | 47.103 | 1475 | 116.1 (13.8) | 253.0 (14.3) |  |
| magic-dnsd 0.11.0 | workers=8 io_uring=true batch=32 pin=false | inet6 | rate 50k | 49,999 | 0.147 | 0.219 | 0.399 | 2.943 | 0 | 116.1 (13.8) | 253.0 (14.3) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=true | inet | max | 278,954 | 0.251 | 2.175 | 2.495 | 4.223 | 1846 | 113.2 (11.8) | 249.9 (12.3) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=true | inet | rate 50k | 49,999 | 0.113 | 0.175 | 0.407 | 3.391 | 0 | 113.2 (11.8) | 249.9 (12.3) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=true | inet6 | max | 251,447 | 0.335 | 2.431 | 3.007 | 4.095 | 1856 | 113.2 (11.8) | 250.0 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=true | inet6 | rate 50k | 49,999 | 0.113 | 0.159 | 0.215 | 2.303 | 0 | 113.2 (11.8) | 250.0 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=true | inet | max | 265,523 | 0.639 | 2.111 | 2.687 | 3.455 | 1641 | 114.1 (12.0) | 250.9 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=true | inet | rate 50k | 49,999 | 0.139 | 0.195 | 0.251 | 2.431 | 0 | 114.1 (12.0) | 250.9 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=true | inet6 | max | 233,769 | 0.591 | 2.559 | 3.071 | 4.223 | 1701 | 114.1 (12.0) | 250.9 (12.4) |  |
| magic-dnsd 0.11.0 | workers=4 io_uring=true batch=32 pin=true | inet6 | rate 50k | 49,999 | 0.143 | 0.203 | 0.243 | 0.439 | 0 | 114.1 (12.0) | 250.9 (12.4) |  |
| bind BIND 9.20.31 | threads=4 | inet | max | 189,732 | 1.087 | 3.135 | 3.711 | 4.223 | 1541 | 1639.7 (1627.7) | 1643.7 (1631.5) |  |
| bind BIND 9.20.31 | threads=4 | inet | rate 50k | 49,999 | 0.127 | 0.191 | 0.239 | 0.527 | 0 | 1639.7 (1627.7) | 1643.7 (1631.5) |  |
| bind BIND 9.20.31 | threads=4 | inet6 | max | 162,098 | 0.303 | 3.711 | 4.095 | 4.991 | 1871 | 1639.7 (1627.7) | 1644.8 (1632.7) |  |
| bind BIND 9.20.31 | threads=4 | inet6 | rate 50k | 49,999 | 0.127 | 0.191 | 0.239 | 1.119 | 0 | 1639.7 (1627.7) | 1644.8 (1632.7) |  |
| pdns pdns | threads=4 | inet | max | 149,744 | 0.447 | 5.375 | 59.391 | 69.631 | 1485 | 424.7 (408.5) | 1118.2 (1102.0) |  |
| pdns pdns | threads=4 | inet | rate 50k | 47,748 | 0.159 | 4.863 | 40.959 | 46.079 | 1156 | 424.7 (408.5) | 1138.8 (1122.5) |  |
| pdns pdns | threads=4 | inet6 | max | 92,027 | 0.511 | 9.215 | 61.439 | 69.631 | 659 | 424.7 (408.5) | 1142.0 (1125.8) |  |
| pdns pdns | threads=4 | inet6 | rate 50k | 47,557 | 0.163 | 4.735 | 41.983 | 47.103 | 1108 | 424.7 (408.5) | 1142.3 (1126.0) |  |

### Cenário 2 — recursivo, ~95% cache hit

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | max | 207,363 | 0.243 | 1.599 | 120.831 | 151.551 | 18 | 67.4 (58.3) | 641.9 (632.8) | hit 95.0% |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.111 | 0.263 | 0.463 | 1.439 | 0 | 67.4 (58.3) | 643.7 (634.6) | hit 95.0% |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | max | 238,061 | 0.163 | 1.599 | 51.199 | 196.607 | 2 | 68.9 (59.6) | 486.5 (477.1) | hit 95.0% |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.113 | 0.263 | 0.415 | 1.471 | 0 | 68.9 (59.6) | 488.0 (478.6) | hit 95.0% |
| bind BIND 9.20.31 | threads=4 | inet | max | 142,804 | 0.327 | 4.351 | 5.631 | 7.295 | 1866 | 24.6 (12.4) | 104.1 (91.9) |  |
| bind BIND 9.20.31 | threads=4 | inet | rate 50k | 49,999 | 0.125 | 0.303 | 0.623 | 0.991 | 0 | 24.6 (12.4) | 129.0 (116.9) |  |
| pdns PowerDNS Recursor 5.4.9 | threads=4 | inet | max | 160,928 | 0.703 | 11.263 | 69.631 | 116.735 | 0 | 38.5 (17.9) | 261.8 (241.2) |  |
| pdns PowerDNS Recursor 5.4.9 | threads=4 | inet | rate 50k | 49,999 | 0.107 | 0.263 | 0.463 | 0.767 | 0 | 38.5 (17.9) | 325.9 (305.2) |  |

### Cenário 3 — filtro (1M domínios + 500 regex)

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | max | 260,338 | 0.327 | 2.303 | 2.687 | 3.519 | 1860 | 130.8 (20.3) | 268.6 (21.8) | queries-auth.txt |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.111 | 0.155 | 0.187 | 0.439 | 0 | 130.8 (20.3) | 268.6 (21.8) | queries-auth.txt |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | max | 266,505 | 0.279 | 2.303 | 2.751 | 3.647 | 1849 | 130.8 (20.3) | 268.6 (21.8) | queries-filter.txt; NOERROR 3997756 NXDOMAIN 3997753 |
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.111 | 0.151 | 0.183 | 0.479 | 0 | 130.8 (20.3) | 268.6 (21.8) | queries-filter.txt; NOERROR 749994 NXDOMAIN 749995 |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | max | 274,494 | 0.175 | 1.887 | 18.943 | 44.031 | 1518 | 132.6 (22.7) | 271.5 (25.3) | queries-auth.txt |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.115 | 0.147 | 0.171 | 0.439 | 0 | 132.6 (22.7) | 271.5 (25.3) | queries-auth.txt |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | max | 276,906 | 0.155 | 1.919 | 17.407 | 35.839 | 1439 | 132.6 (22.7) | 271.5 (25.3) | queries-filter.txt; NOERROR 4153714 NXDOMAIN 4153684 |
| magic-dnsd 0.11.0 | workers=8 io_uring=false batch=32 pin=false | inet | rate 50k | 49,999 | 0.113 | 0.143 | 0.167 | 0.367 | 0 | 132.6 (22.7) | 271.5 (25.3) | queries-filter.txt; NOERROR 749994 NXDOMAIN 749995 |

### Cenário 4 — linha de base (sem escritas)

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 50,000 | 0.107 | 0.143 | 0.175 | 0.439 | 0 | 113.8 (11.8) | 250.9 (12.6) |  |

### Cenário 4 — write storm (escritas LMDB concorrentes)

| alvo | config | família | modo | QPS | p50 ms | p95 ms | p99 ms | p99.9 ms | perdidas | RSS ocioso MB (anon) | RSS pico MB (anon) | extra |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| magic-dnsd 0.11.0 | workers=4 io_uring=false batch=32 pin=false | inet | rate 50k | 50,000 | 0.109 | 0.147 | 0.179 | 0.455 | 0 | 113.8 (11.8) | 250.9 (12.6) | 1009 upd/min, falhas 0 |
