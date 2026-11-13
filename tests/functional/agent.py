"""Agent exécuté *dans* un netns (via `ip netns exec`) par les tests fonctionnels.

Usage : python3 agent.py <commande> '<json args>'
Le résultat est une ligne JSON sur stdout. Les serveurs (`tcp_server`,
`udp_server`, `sniff`) impriment d'abord `{"ready": true}` puis tournent
jusqu'à leur arrêt (SIGTERM) ou leur timeout.
"""

import json
import select
import signal
import socket
import subprocess
import sys
import time


def emit(obj):
    print(json.dumps(obj), flush=True)


def _listen(kind, port):
    """Socket double pile (IPv4 + IPv6) sur `port`."""
    s = socket.socket(socket.AF_INET6, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    return s


def tcp_server(ports):
    socks = []
    for p in ports:
        s = _listen(socket.SOCK_STREAM, p)
        s.listen(64)
        socks.append(s)
    emit({"ready": True})
    while True:
        readable, _, _ = select.select(socks, [], [])
        for s in readable:
            conn, _ = s.accept()
            try:
                conn.sendall(b"ok")
            finally:
                conn.close()


def udp_server(ports):
    socks = [_listen(socket.SOCK_DGRAM, p) for p in ports]
    emit({"ready": True})
    while True:
        readable, _, _ = select.select(socks, [], [])
        for s in readable:
            data, peer = s.recvfrom(65535)
            s.sendto(b"ok", peer)


def _family(host):
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def tcp_connect(host, port, timeout=1.0, source=None, sport=0):
    s = socket.socket(_family(host), socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        if source or sport:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((source or "", sport))
        s.connect((host, port))
        ok = s.recv(2) == b"ok"
    except OSError as e:
        return {"ok": False, "error": str(e)}
    finally:
        s.close()
    return {"ok": ok}


def udp_query(host, port, timeout=1.0, size=8, source=None):
    """Socket UDP connectée : Linux ne remonte les erreurs ICMP (port
    injoignable…) qu'aux sockets connectées — `refused` les distingue d'un
    simple timeout."""
    s = socket.socket(_family(host), socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        if source:
            s.bind((source, 0))
        s.connect((host, port))
        s.send(b"x" * size)
        data = s.recv(16)
        return {"ok": data == b"ok"}
    except ConnectionRefusedError as e:
        return {"ok": False, "refused": True, "error": str(e)}
    except OSError as e:
        return {"ok": False, "refused": False, "error": str(e)}
    finally:
        s.close()


def ping(host, count=10, interval=0.01, timeout=1):
    cmd = ["ping", "-6" if ":" in host else "-4", "-n", "-q", "-c", str(count),
           "-i", str(interval), "-W", str(timeout), host]
    out = subprocess.run(cmd, capture_output=True, text=True).stdout
    received = 0
    for line in out.splitlines():
        if "received" in line:
            received = int(line.split(",")[1].split()[0])
    return {"sent": count, "received": received}


# --- scapy -------------------------------------------------------------------

def _scapy():
    from scapy import all as scapy  # import tardif : scapy est optionnel
    scapy.conf.verb = 0
    return scapy


def send(iface, packets):
    """Envoie des paquets décrits en syntaxe scapy (ex. "Ether()/IP(dst=...)")."""
    scapy = _scapy()
    env = {k: getattr(scapy, k) for k in dir(scapy) if not k.startswith("_")}
    pkts = [eval(p, {"__builtins__": {}}, env) for p in packets]  # noqa: S307 — entrée des tests
    scapy.sendp([p if isinstance(p, (bytes, bytearray)) else p for p in pkts],
                iface=iface)
    return {"sent": len(pkts)}


def sniff(iface, bpf_filter=None, timeout=2.0, udp_dport=None, dump=0):
    """Compte les trames reçues sur `iface` : une trame vue ici a passé XDP.

    `udp_dport` filtre après dissection par scapy, pas dans le noyau : le noyau
    retire l'étiquette VLAN externe des données avant le filtre BPF de la
    socket, donc `ether proto 0x88a8` ne matche jamais une trame QinQ reçue.
    `dump` borne le nombre de trames renvoyées en hexa (champ "dump" du
    résultat JSON) pour l'audit des runts — les POC passent ce kwarg sous
    ce nom exact.
    """
    scapy = _scapy()
    seen = []
    frames = []

    def keep(pkt):
        if udp_dport is None or (pkt.haslayer(scapy.UDP) and pkt[scapy.UDP].dport == udp_dport):
            seen.append(pkt)
            if dump and len(frames) < dump:
                frames.append(bytes(pkt).hex())

    sniffer = scapy.AsyncSniffer(iface=iface, filter=bpf_filter, store=False, prn=keep)
    sniffer.start()
    deadline = time.time() + 2
    while not getattr(sniffer, "running", False) and time.time() < deadline:
        time.sleep(0.01)
    if not getattr(sniffer, "running", False):
        # A filter that fails to compile leaves the sniffer dead. Without this
        # check the caller silently reads count=0 and mistakes it for "packet
        # dropped" — e.g. `tcp src host X` is invalid BPF (`tcp` is not a
        # qualifier for `host`; the correct form is `tcp and src host X`).
        raise RuntimeError(f"sniff : filtre BPF invalide ou socket non attachée : {bpf_filter!r}")
    time.sleep(0.2)  # socket attachée avant de signaler « prêt »
    emit({"ready": True})
    time.sleep(timeout)
    try:
        sniffer.stop()
    except Exception as e:  # noqa: BLE001 — scapy 2.8/3.14 : stop() peut lever
        # (thread déjà mort, filtre BPF refusé au detach) ; le compte des
        # trames vues reste valide, on le publie quand même — sinon le
        # résultat JSON du sniff est perdu (IndexError côté test).
        print(f"sniff : stop : {e}", file=sys.stderr, flush=True)
    return {"count": len(seen), "dump": frames}


def flood(iface, template, count, start=0):
    """Rafale de `count` paquets : `template` est une expression scapy
    évaluée pour chaque i de [start, start+count) avec `i` injecté dans
    l'environnement (ex. 'IP(src="198.51.1.%d", sport=30000+i)' —
    opérateurs seuls, builtins neutralisés comme dans send). Un seul
    gabarit transite par argv : remplir une LRU 65k/262k ne se heurte
    ni à ARG_MAX ni à un spawn par lot.
    """
    sc = _scapy()
    env = {k: getattr(sc, k) for k in dir(sc) if not k.startswith("_")}
    env["i"] = start
    pkts = []
    for i in range(start, start + count):
        env["i"] = i
        pkts.append(eval(template, {"__builtins__": {}}, env))  # noqa: S307 — entrée des tests
    sc.sendp(pkts, iface=iface, verbose=0)
    return {"sent": len(pkts)}


COMMANDS = {
    "tcp_server": tcp_server,
    "udp_server": udp_server,
    "tcp_connect": tcp_connect,
    "udp_query": udp_query,
    "ping": ping,
    "send": send,
    "flood": flood,
    "sniff": sniff,
}


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    cmd, args = sys.argv[1], json.loads(sys.argv[2]) if len(sys.argv) > 2 else {}
    result = COMMANDS[cmd](**args)
    if result is not None:
        emit(result)


if __name__ == "__main__":
    main()
