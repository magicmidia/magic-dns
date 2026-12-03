"""Cenário 4 pelo caminho real: consulta o TXT do storm no nó a cada ~2 ms e mede a propagação.

O `magicdns:bench:storm` grava "rev-<n> <unix time da mudança>" no TXT; a propagação de cada revisão é o
instante em que o nó passa a respondê-la menos o instante gravado (mesmo relógio: containers no mesmo host).
Revisões que o nó pula (deltas agrupados) não contam como perda: só a última de cada resposta é medida.

Uso: python3 storm_watch.py <servidor> <nome> <segundos>   → uma linha JSON na stdout
     python3 storm_watch.py --selftest
"""
import json
import random
import socket
import struct
import sys
import time


def query(name):
    qid = random.randrange(65536)
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split("."))
    return struct.pack(">HHHHHH", qid, 0, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", 16, 1)


def skip_name(msg, i):
    while msg[i]:
        if msg[i] & 0xC0 == 0xC0:
            return i + 2
        i += 1 + msg[i]
    return i + 1


def first_txt(msg):
    """Texto do primeiro TXT da resposta (strings concatenadas) ou None."""
    if len(msg) < 12 or not struct.unpack(">H", msg[6:8])[0]:
        return None
    i = skip_name(msg, 12) + 4
    i = skip_name(msg, i)
    rtype, _, _, rdlen = struct.unpack(">HHIH", msg[i : i + 10])
    if rtype != 16:
        return None
    i, end, out = i + 10, i + 10 + rdlen, b""
    while i < end:
        out += msg[i + 1 : i + 1 + msg[i]]
        i += 1 + msg[i]
    return out.decode()


def pct(values, p):
    return round(values[min(len(values) - 1, int(len(values) * p / 100))] * 1000, 1) if values else None


def watch(server, name, seconds):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.05)
    last, delays, timeouts = 0, [], 0
    end = time.time() + seconds
    while time.time() < end:
        sock.sendto(query(name), (server, 53))
        try:
            text = first_txt(sock.recv(4096))
        except socket.timeout:
            timeouts += 1
            continue
        now = time.time()
        # O comando grava o conteúdo entre aspas e o nó serve o texto como veio (aspas incluídas).
        text = (text or "").strip('"')
        if text.startswith("rev-"):
            rev, _, stamp = text[4:].partition(" ")
            if int(rev) > last and stamp:
                last = int(rev)
                delays.append(now - float(stamp))
        time.sleep(0.002)
    delays.sort()
    return {
        "revisions_seen": len(delays),
        "last_revision": last,
        "watch_timeouts": timeouts,
        "prop_p50_ms": pct(delays, 50),
        "prop_p99_ms": pct(delays, 99),
        "prop_max_ms": round(delays[-1] * 1000, 1) if delays else None,
    }


def selftest():
    q = query("storm.bench-storm.test.")
    rdata = b"\x0frev-7 100.25000"
    answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 60, len(rdata)) + rdata
    resp = q[:2] + b"\x84\x00" + q[4:6] + b"\x00\x01" + q[8:] + answer
    assert first_txt(resp) == "rev-7 100.25000", first_txt(resp)
    assert first_txt(q) is None
    assert pct([0.001, 0.002, 0.010], 50) == 2.0
    print("ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    else:
        print(json.dumps(watch(sys.argv[1], sys.argv[2], float(sys.argv[3]))))
