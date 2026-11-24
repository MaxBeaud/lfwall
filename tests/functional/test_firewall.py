"""Comportement de bout en bout : DSL → maps → XDP → paquets réels (3.6, 3.7, 7)."""

import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from conftest import (CLIENT4, CLIENT4_ALT, CLIENT6, CLIENT_IF, FW4, FW6, FW_IF,
                      FWS_IF, LFWALL, SRV4, SRV6, wait_until)

CHAIN = f'ingress on "{FW_IF}"'


def connects(topology, port, host=FW4, **kw):
    return topology.client.agent("tcp_connect", host=host, port=port, **kw)["ok"]


# --- Verdicts de base --------------------------------------------------------------


def test_allow_port_and_policy_drop(lfw, topology, servers):
    servers(tcp=[22, 23])
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "ssh" allow tcp dport 22;
        }}
    """)
    assert connects(topology, 22)
    assert not connects(topology, 23), "policy drop : le port 23 doit être filtré"


def test_policy_allow_with_drop_rule(lfw, topology, servers):
    servers(tcp=[22, 23])
    lfw.load(f"""
        {CHAIN} {{
            policy allow;
            rule "no-telnet" drop tcp dport 23;
        }}
    """)
    assert connects(topology, 22)
    assert not connects(topology, 23)


def test_first_concrete_match_wins(lfw, topology, servers):
    servers(tcp=[8080])
    lfw.load(f"""
        {CHAIN} {{
            policy allow;
            rule "deny"  drop  tcp dport 8080;
            rule "allow" allow tcp dport 8080;
        }}
    """)
    assert not connects(topology, 8080), "3.7.4 : la première règle concrète stoppe le scan"


def test_port_list_range_and_set(lfw, topology, servers):
    servers(tcp=[7002, 9001, 9003, 8443])
    lfw.load(f"""
        set web = {{ 8443, 9000..9002 }};
        {CHAIN} {{
            policy drop;
            rule "web"  allow tcp dport web;
            rule "list" allow tcp dport {{7001, 7002}};
        }}
    """)
    assert connects(topology, 8443)
    assert connects(topology, 9001)
    assert not connects(topology, 9003)
    assert connects(topology, 7002)


def test_source_set_and_negation(lfw, topology, servers):
    servers(tcp=[22, 80])
    lfw.load(f"""
        set admins = {{ {CLIENT4}/32 }};
        {CHAIN} {{
            policy allow;
            rule "ssh-admins" allow tcp from admins dport 22;
            rule "ssh-others" drop  tcp dport 22;
            rule "web-admins" drop  tcp not from admins dport 80;
        }}
    """)
    assert connects(topology, 22, source=CLIENT4)
    assert not connects(topology, 22, source=CLIENT4_ALT)
    assert connects(topology, 80, source=CLIENT4)
    assert not connects(topology, 80, source=CLIENT4_ALT)


def test_sport(lfw, topology, servers):
    servers(tcp=[22])
    lfw.load(f"""
        {CHAIN} {{
            policy allow;
            rule "low-sport" drop tcp sport 1..1023;
        }}
    """)
    assert connects(topology, 22, sport=40000)
    assert not connects(topology, 22, sport=999)


def test_udp_and_len(lfw, topology, servers):
    servers(udp=[5353])
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "small-mdns" allow udp dport 5353 and len 0..200;
        }}
    """)
    assert topology.client.agent("udp_query", host=FW4, port=5353, size=50)["ok"]
    assert not topology.client.agent("udp_query", host=FW4, port=5353, size=500)["ok"]


def test_ipv6(lfw, topology, servers):
    servers(tcp=[22])
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "v6-ssh" allow tcp from fd77::/64 dport 22;
        }}
    """)
    assert connects(topology, 22, host=FW6)
    assert not connects(topology, 22, host=FW4), "aucune règle IPv4 : policy drop"


def test_dnf_or(lfw, topology, servers):
    servers(tcp=[22, 80, 443])
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "either" allow tcp dport 22 or tcp dport 443;
        }}
    """)
    assert connects(topology, 22)
    assert connects(topology, 443)
    assert not connects(topology, 80)


def test_icmp_limit(lfw, topology):
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "icmp" allow icmp with limit 5/s;
        }}
    """)
    # 100 pings en ~1 s : rafale de 5, puis 5/s (GCRA). La limite est par
    # règle, pas par CPU : au-delà du budget la règle est non matchante →
    # policy drop (3.6).
    r = topology.client.agent("ping", host=FW4, count=100, interval=0.01)
    assert 5 <= r["received"] <= 12, r


def test_slow_rate_limit_refills(lfw, topology):
    """Un taux bas (< 1/4 s) se recharge : l'ancien bucket Q32 tronquait à 0."""
    lfw.load(f'{CHAIN} {{ policy drop; rule "icmp" allow icmp with limit 1/2s; }}')
    first = topology.client.agent("ping", host=FW4, count=3, interval=0.2)
    assert first["received"] == 1, f"rafale de 1 : {first}"
    time.sleep(2.2)
    again = topology.client.agent("ping", host=FW4, count=1)
    assert again["received"] == 1, "le budget doit se recharger après la fenêtre"


def test_interface_without_chain_is_not_filtered(lfw, topology, servers):
    """D17 : seules les interfaces couvertes par une chaîne sont attachées."""
    servers(tcp=[22])
    lfw.load('ingress on "lo" { policy drop; }')
    assert connects(topology, 22), "lfwf0 n'est couverte par aucune chaîne : chemin standard du noyau"


# --- Cycle de vie (section 7) ------------------------------------------------------


def test_hot_reload_rollback_and_status(lfw, topology, servers):
    servers(tcp=[22, 23])
    lfw.load(f'{CHAIN} {{ policy drop; rule "a" allow tcp dport 22; }}', name="a")
    assert connects(topology, 22) and not connects(topology, 23)

    lfw.load(f'{CHAIN} {{ policy drop; rule "b" allow tcp dport 23; }}', name="b")
    assert connects(topology, 23) and not connects(topology, 22), "swap atomique vers la génération B"

    out = lfw.cli("rollback").stdout
    assert "bascule" in out, f"rollback d'un pas = bascule de slot (5.1) : {out!r}"
    assert connects(topology, 22) and not connects(topology, 23), "rollback vers la révision 1"

    status = json.loads(lfw.cli("status", "--json").stdout)
    assert status["revision"] == 1
    assert any(i["iface"] == FW_IF for i in status["interfaces"])


_SYS_BPF = {"x86_64": 321, "aarch64": 280, "riscv64": 280}


def _abi_version():
    """LFW_ABI_VERSION lu de src/xdp/abi.h (source de vérité unique)."""
    import re
    header = (Path(__file__).resolve().parents[2] / "src" / "xdp" / "abi.h").read_text()
    m = re.search(r"#define LFW_ABI_VERSION (\d+)", header)
    return int(m.group(1))


def _read_epoch(pin_dir):
    """Lit `lfw_epoch[0]` (u32) via bpf(2) : BPF_OBJ_GET puis BPF_MAP_LOOKUP_ELEM.

    Chemin épinglé : <pin_dir du démon>/v<LFW_ABI_VERSION>/lfw_epoch (loader.cpp).
    Pas de dépendance à bpftool. La version est lue du source (ABI 5→6 : le
    chemin codé en dur « v5 » ne suitait pas les bumps).
    """
    import ctypes
    import os
    import platform

    nr = _SYS_BPF.get(platform.machine())
    if nr is None:
        pytest.skip(f"numéro de syscall bpf(2) inconnu pour {platform.machine()}")
    libc = ctypes.CDLL(None, use_errno=True)
    path = ctypes.create_string_buffer(
        os.fsencode(pin_dir / f"v{_abi_version()}" / "lfw_epoch"))

    attr = ctypes.create_string_buffer(128)
    ctypes.c_uint64.from_buffer(attr, 0).value = ctypes.addressof(path)  # pathname
    fd = libc.syscall(nr, 7, attr, 128)  # BPF_OBJ_GET
    assert fd >= 0, f"BPF_OBJ_GET {path.value!r} : {os.strerror(ctypes.get_errno())}"
    try:
        key, val = ctypes.c_uint32(0), ctypes.c_uint32(0)
        attr = ctypes.create_string_buffer(128)
        ctypes.c_uint32.from_buffer(attr, 0).value = fd
        ctypes.c_uint64.from_buffer(attr, 8).value = ctypes.addressof(key)
        ctypes.c_uint64.from_buffer(attr, 16).value = ctypes.addressof(val)
        rc = libc.syscall(nr, 1, attr, 128)  # BPF_MAP_LOOKUP_ELEM
        assert rc == 0, f"lookup lfw_epoch : {os.strerror(ctypes.get_errno())}"
        return val.value
    finally:
        os.close(fd)


def test_epoch_increases_on_reload_and_rollback(lfw):
    """L'époque du cache de verdicts (lfw_epoch) croît strictement à chaque
    changement de génération : load, reload, load, puis rollback (ABI v5)."""
    pin = lfw.pin_dir
    lfw.load(f'{CHAIN} {{ policy drop; rule "a" allow tcp dport 22; }}', name="a")
    e1 = _read_epoch(pin)
    assert e1 >= 1, f"le premier déploiement doit amener l'époque à >= 1 (lu {e1})"

    lfw.cli("reload")
    e2 = _read_epoch(pin)
    assert e2 > e1, f"reload doit incrémenter l'époque ({e1} → {e2})"

    lfw.load(f'{CHAIN} {{ policy drop; rule "b" allow tcp dport 23; }}', name="b")
    e3 = _read_epoch(pin)
    assert e3 > e2, f"load d'une 2e révision doit incrémenter l'époque ({e2} → {e3})"

    out = lfw.cli("rollback").stdout
    e4 = _read_epoch(pin)
    assert e4 > e3, f"rollback est une nouvelle génération de cache ({e3} → {e4}) : {out!r}"


def test_interface_removed_from_config_is_detached(lfw, topology, servers):
    """Une interface qui n'est plus couverte est détachée, pas laissée en drop."""
    servers(tcp=[22])
    lfw.load(f'{CHAIN} {{ policy drop; }}', name="covered")
    assert not connects(topology, 22)
    lfw.load('ingress on "lo" { policy allow; }', name="moved")
    assert connects(topology, 22), "lfwf0 retirée de la config : chemin standard du noyau"
    status = json.loads(lfw.cli("status", "--json").stdout)
    assert not any(i["iface"] == FW_IF for i in status["interfaces"]), status


def test_daemon_ne_fuit_pas_de_descripteurs(lfw, topology, servers):
    """Le démon persistant ne fuit aucun descripteur de fichier : le nombre
    de fd ouverts reste stable après des chargements alternant les interfaces
    couvertes (liens TCX épinglés/désépinglés) et des rechargements."""
    fd_dir = f"/proc/{lfw.daemon.pid}/fd"
    lfw.load(f'{CHAIN} {{ policy drop; }}', name="a")
    lfw.load('ingress on "lo" { policy allow; }', name="b")
    n0 = len(os.listdir(fd_dir))  # régime établi
    for k in range(3):
        lfw.load(f'{CHAIN} {{ policy drop; }}', name=f"a{k}")
        lfw.load('ingress on "lo" { policy allow; }', name=f"b{k}")
        lfw.cli("reload")
    n1 = len(os.listdir(fd_dir))
    # Tolérance +2 : fd transitoires (listdir lui-même, connexion acceptée).
    # Une fuite par requête donnerait au moins +6 sur 6 chargements.
    assert n1 <= n0 + 2, f"fuite de descripteurs : {n0} -> {n1}"


def test_lfwalld_tourne_capacites_reduites(lfw, topology):
    """Le démon n'a que CAP_BPF + CAP_NET_ADMIN + CAP_PERFMON (spec 8.1) et
    déploie pourtant normalement."""
    lfw.load(f'{CHAIN} {{ policy drop; }}', name="caps")
    champs = {}
    for ligne in Path(f"/proc/{lfw.daemon.pid}/status").read_text().splitlines():
        cle, _, val = ligne.partition(":")
        if cle in ("CapEff", "CapPrm", "CapBnd"):
            champs[cle] = int(val.strip(), 16)
    attendu = (1 << 39) | (1 << 12) | (1 << 38)  # BPF | NET_ADMIN | PERFMON
    for cle in ("CapEff", "CapPrm", "CapBnd"):
        assert champs[cle] == attendu, f"{cle} = {champs[cle]:#x}, attendu {attendu:#x}"


def test_rollback_beyond_previous_generation_redeploys(lfw, topology, servers):
    """Révision absente des deux slots : l'IR stocké est recompilé (5.1)."""
    servers(tcp=[22, 23, 24])
    for port in (22, 23, 24):
        lfw.load(f'{CHAIN} {{ policy drop; rule allow tcp dport {port}; }}', name=f"p{port}")
    out = lfw.cli("rollback", "1").stdout
    assert "bascule" not in out and "redéployée" in out, out
    assert connects(topology, 22) and not connects(topology, 24)


def test_ruleset_enable_disable_extra_roots(lfw, topology, servers):
    """D18 : `ruleset enable` ajoute une racine additionnelle (fusion en fin
    d'`extends` de la racine), `disable` la retire ; seules les racines
    additionnelles sont désactivables (3.4, 7.2)."""
    servers(tcp=[22, 80, 8080])
    lfw.load(f"""
        {CHAIN} {{ policy drop; rule "ssh" allow tcp dport 22; }}
        ruleset base {{ {CHAIN} {{ rule "alt" allow tcp dport 8080; }} }}
        ruleset web extends base {{ {CHAIN} {{ rule "http" allow tcp dport 80; }} }}
    """)
    assert connects(topology, 22) and not connects(topology, 80) and not connects(topology, 8080)

    lfw.cli("ruleset", "enable", "web")
    assert connects(topology, 80) and connects(topology, 8080), "web et son parent base compilés"
    assert "déjà actif" in lfw.cli("ruleset", "enable", "web").stdout, "enable idempotent"
    assert "sans effet" in lfw.cli("ruleset", "enable", "base").stdout, "base déjà atteint par héritage"

    listing = json.loads(lfw.cli("ruleset", "list", "--json").stdout)["rulesets"]
    status = {m["name"]: m["status"] for m in listing}
    assert status == {"root": "root", "web": "extra", "base": "inherited"}, listing

    for name in ("base", "root"):
        r = lfw.cli("ruleset", "disable", name, check=False)
        assert r.returncode != 0 and "non désactivable" in r.stderr, (name, r.stderr)
    assert connects(topology, 80), "un refus ne redéploie rien"

    # L'activation survit à un reload (état persisté).
    lfw.cli("reload")
    assert connects(topology, 80)

    lfw.cli("ruleset", "disable", "web")
    assert connects(topology, 22) and not connects(topology, 80) and not connects(topology, 8080)
    assert "déjà inactif" in lfw.cli("ruleset", "disable", "web").stdout, "disable idempotent"


def test_reload_under_traffic_is_lossless(lfw, topology):
    """Swap atomique : du trafic autorisé par toutes les générations ne perd
    aucun paquet pendant une série de rechargements."""
    configs = [
        f'{CHAIN} {{ policy drop; rule "icmp" allow icmp; rule "x{i}" allow tcp dport {1000 + i}; }}'
        for i in range(2)
    ]
    lfw.load(configs[0], name="r0")
    # -c plutôt que -w : une échéance couperait la dernière réponse en vol.
    pinger = subprocess.Popen(
        ["ip", "netns", "exec", topology.client.name, "ping", "-4", "-n", "-q", "-i", "0.005", "-W", "1",
         "-c", "1200", FW4],
        stdout=subprocess.PIPE, text=True)
    for i in range(20):
        lfw.load(configs[i % 2], name=f"r{i % 2}")
    out, _ = pinger.communicate(timeout=20)
    stats = next(line for line in out.splitlines() if "received" in line)
    sent, received = (int(x.split()[0]) for x in stats.split(",")[:2])
    assert sent > 100 and received == sent, f"pertes pendant les rechargements : {stats}"


def test_invalid_config_is_never_deployed(lfw, topology, servers):
    servers(tcp=[22])
    lfw.load(f'{CHAIN} {{ policy drop; rule "a" allow tcp dport 22; }}')
    r = lfw.load(f'{CHAIN} {{ policy drop; rule "a" allow tcp dport nope; }}', check=False)
    assert r.returncode == 1 and "E020" in r.stderr
    assert connects(topology, 22), "3.1.4 : l'ancienne configuration reste en place"


def test_dynamic_set(lfw, topology, servers):
    servers(tcp=[2323])
    lfw.load(f"""
        set blocked = {{}} dynamic;
        {CHAIN} {{
            policy allow;
            rule "blocklist" drop from blocked;
        }}
    """)
    assert connects(topology, 2323)
    lfw.cli("set", "add", "blocked", CLIENT4)
    assert not connects(topology, 2323)
    lfw.cli("set", "remove", "blocked", CLIENT4)
    assert connects(topology, 2323)

    lfw.cli("set", "add", "blocked", CLIENT4, "--timeout", "2s")
    assert not connects(topology, 2323)
    assert wait_until(lambda: connects(topology, 2323, timeout=0.5), timeout=4), "expiration --timeout"


def test_set_add_rejected_on_static_set(lfw):
    lfw.load(f'set s = {{ 10.0.0.0/8 }}; {CHAIN} {{ policy allow; rule drop from s; }}')
    r = lfw.cli("set", "add", "s", "192.0.2.1", check=False)
    assert r.returncode == 1 and "statique" in r.stderr


# --- inspect (3.6) : slow path complet — fil dédié, workers Luau, cache -------

SCRIPT_ALLOW = """\
    --!strict
    function probe(pkt)
        return false
    end
"""

SCRIPT_DROP = """\
    --!strict
    function probe(pkt)
        return true
    end
"""

SCRIPT_BAN = """\
    --!strict
    function probe(pkt)
        fw.set("blocklist"):add(pkt.ip.src)
        fw.log("warn", "banissement", {src = pkt.ip.src})
        return true
    end
"""

SCRIPT_BUSY = """\
    --!strict
    function probe(pkt)
        while true do end
    end
"""


def connect_timed(topology, port, **kw):
    t0 = time.monotonic()
    ok = connects(topology, port, **kw)
    return ok, time.monotonic() - t0


@pytest.mark.parametrize("on_miss,slow_first", [("drop", True), ("allow", False)])
def test_inspect_allow_and_first_syn_dropped(lfw, topology, servers, on_miss, slow_first):
    """3.6 étapes 1-4 : le 1er paquet remonté prend le verdict provisoire
    `on-miss` (drop → SYN perdu, la retransmission — même 5-tuple — est servie
    par le cache des verdicts ; allow → connexion immédiate)."""
    servers(tcp=[22])
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "probe" inspect tcp dport 22 with limit 100/s, on-miss {on_miss};
        }}
    """, script=SCRIPT_ALLOW)
    ok, dt = connect_timed(topology, 22, timeout=4.0)
    assert ok, f"connexion refusée (on-miss {on_miss})\n{lfw.daemon_log()}"
    # La retransmission SYN part ~1 s après le 1er ; un délai < 0,8 s prouve
    # que le 1er SYN n'a pas été posé. Pour drop, la connexion à ~1 s (et pas
    # jamais) prouve que la retransmission est servie par le cache.
    assert (dt >= 0.8) is slow_first, f"on-miss {on_miss} : premier SYN {'non ' if slow_first else ''}posé ({dt:.2f}s)"
    if slow_first:
        assert dt < 2.5, f"retransmission servie par le cache, pas la re-remontée ({dt:.2f}s)"


def test_inspect_drop_via_luau(lfw, topology, servers):
    """Le verdict drop du worker Luau est mis en cache : le 1er SYN est posé
    (on-miss drop), sa retransmission consulte le cache rempli par le slow
    path — la connexion n'aboutit jamais, sans repasser par le démon."""
    servers(tcp=[22])
    lfw.load(f"""
        {CHAIN} {{
            policy allow;
            rule "probe" inspect tcp dport 22 with limit 100/s;
        }}
    """, script=SCRIPT_DROP)
    assert not connects(topology, 22, timeout=4.0)
    assert not connects(topology, 22, timeout=4.0), "verdict en cache : refus stable"


def test_inspect_timeout_takes_policy(lfw, topology, servers):
    """3.6 étape 3 / 8.1 : un worker coincé (boucle infinie, budget dépassé)
    est interrompu → verdict = policy de la chaîne + alerte."""
    servers(tcp=[22])
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "probe" inspect tcp dport 22 with limit 100/s;
        }}
    """, script=SCRIPT_BUSY)
    # on-miss drop (défaut) : le SYN d'origine est posé ; sa retransmission
    # consulte le cache — rempli par le slow path avec la policy (drop) —
    # et est posée à son tour. La connexion n'aboutit jamais.
    ok1, _ = connect_timed(topology, 22, timeout=3.0)
    ok2, _ = connect_timed(topology, 22, timeout=3.0)
    assert not ok1 and not ok2, "budget dépassé : policy drop appliquée et cachée"
    assert "→ policy" in lfw.daemon_log(), lfw.daemon_log()


def test_inspect_reload_changes_verdict(lfw, topology, servers):
    """8.1 hot-reload : les workers de l'ancienne génération sont tués, les
    verdicts de l'ancienne époque invalidés — le nouveau script décide."""
    servers(tcp=[22])
    rule = f'{CHAIN} {{ policy drop; rule "probe" inspect tcp dport 22 with limit 100/s; }}'
    lfw.load(rule, script=SCRIPT_ALLOW, name="v1")
    ok, _ = connect_timed(topology, 22, timeout=4.0)
    assert ok, "v1 (allow) : connexion acceptée par le slow path"

    lfw.load(rule, script=SCRIPT_DROP, name="v2")
    # v2 (drop) : le cache a été invalidé (époque) et les workers tués ; une
    # retransmission de v1 (allow) ne doit jamais passer sur le flux —
    # nouvelle SYN, nouvelle remontée, verdict drop.
    ok, _ = connect_timed(topology, 22, timeout=4.0)
    assert not ok, "v2 (drop) : verdict Luau de la nouvelle génération"

    lfw.load(rule, script=SCRIPT_ALLOW, name="v3")
    ok, _ = connect_timed(topology, 22, timeout=4.0)
    assert ok, "v3 (allow) : retour à allow"


def test_inspect_epoch_aliasing(lfw, topology, servers):
    """v5 : l'époque (lfw_epoch, monotone) invalide le cache — un verdict
    allow d'une ancienne génération ne peut jamais ressusciter après
    reload→reload qui réutilise le même slot (aliasing d'indice de slot)."""
    servers(tcp=[22])
    rule = f'{CHAIN} {{ policy drop; rule "probe" inspect tcp dport 22 with limit 100/s; }}'
    # allow → drop → drop : après la 3e génération (même slot que la 1re),
    # l'allow caché de v1 doit rester invalide.
    lfw.load(rule, script=SCRIPT_ALLOW, name="e1")
    lfw.load(rule, script=SCRIPT_DROP, name="e2")
    lfw.load(rule, script=SCRIPT_DROP, name="e3")
    ok, _ = connect_timed(topology, 22, timeout=4.0)
    assert not ok, "reload→reload : aucun verdict périmé servi (aliasing d'époque)"


SCRIPT = SCRIPT_ALLOW  # alias du script d'origine (probe → allow)


def test_inspect_deferred_by_concrete_verdict(lfw, topology, servers):
    """3.7.5 : un verdict concret plus loin l'emporte sur le candidat inspect."""
    servers(tcp=[22])
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "probe" inspect tcp dport 22 with limit 100/s;
            rule "ssh"   allow tcp dport 22;
        }}
    """, script=SCRIPT)
    assert connects(topology, 22)


# --- Trames forgées (scapy) ---------------------------------------------------------


def sniffed(topology, bpf_filter, packets, timeout=1.5, **match):
    """Envoie `packets` depuis le client ; renvoie le nombre vu côté fw (après XDP).

    `timeout` is the capture window opened after the sniffer reports ready. The
    send runs in a fresh Python process (scapy import), so on a loaded xdist
    worker it can exceed the 1.5 s default and the packet lands after the
    window closed — callers that need a deterministic count pass a larger one.
    """
    sniffer = topology.fw.spawn("sniff", iface=FW_IF, bpf_filter=bpf_filter, timeout=timeout, **match)
    topology.client.agent("send", iface=CLIENT_IF, packets=packets)
    out, _ = sniffer.communicate(timeout=10)
    return json.loads(out.strip().splitlines()[-1])["count"]


def eth(dst_ip):
    return f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{dst_ip}")'


def test_arp_passes_under_policy_drop(lfw, topology, scapy_available):
    lfw.load(f"{CHAIN} {{ policy drop; }}")
    n = sniffed(topology, "arp and arp[6:2] = 1", [f'Ether(dst="ff:ff:ff:ff:ff:ff")/ARP(pdst="{FW4}", psrc="{CLIENT4}")'])
    assert n == 1, "les trames non IP ne sont pas filtrées"


def test_proto_number(lfw, topology, scapy_available):
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "gre" allow proto 47;
        }}
    """)
    assert sniffed(topology, f"ip proto 47 and dst host {FW4}", [f"{eth(FW4)}/GRE()"]) == 1
    assert sniffed(topology, f"ip proto 50 and dst host {FW4}", [f'{eth(FW4).replace("IP(", "IP(proto=50, ")}/Raw(b"x" * 8)']) == 0


def test_spoofed_source(lfw, topology, scapy_available):
    lfw.load(f"""
        {CHAIN} {{
            policy allow;
            rule "doc-net" drop from 192.0.2.0/24;
        }}
    """)
    spoof = 'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{}", dst="%s")/UDP(dport=9)' % FW4
    assert sniffed(topology, f"udp port 9 and dst host {FW4}", [spoof.format("192.0.2.9")]) == 0
    assert sniffed(topology, f"udp port 9 and dst host {FW4}", [spoof.format("198.51.100.9")]) == 1


def test_ipv6_extension_headers_do_not_bypass(lfw, topology, scapy_available):
    """TCP derrière Hop-by-Hop / Destination Options : le L4 réel est matché."""
    lfw.load(f'{CHAIN} {{ policy allow; rule "no-ssh" drop tcp dport 22; }}')
    base = f'Ether(dst="ff:ff:ff:ff:ff:ff")/IPv6(src="fd77::1", dst="{FW6}")'
    syn = 'TCP(sport=40000, dport={}, flags="S")'
    flt = f"ip6 and dst host {FW6}"
    assert sniffed(topology, flt, [f"{base}/IPv6ExtHdrHopByHop()/{syn.format(22)}"]) == 0
    assert sniffed(topology, flt, [f"{base}/IPv6ExtHdrHopByHop()/IPv6ExtHdrDestOpt()/{syn.format(22)}"]) == 0
    assert sniffed(topology, flt, [f"{base}/IPv6ExtHdrHopByHop()/{syn.format(80)}"]) == 1, "port autorisé : passe"


def test_qinq_is_filtered(lfw, topology, scapy_available):
    """Une trame QinQ (802.1ad + 802.1Q) est analysée, pas passée comme non-IP."""
    lfw.load(f'{CHAIN} {{ policy allow; rule "no-9" drop udp dport 9; }}')
    qinq = 'Ether(dst="ff:ff:ff:ff:ff:ff", type=0x88a8)/Dot1AD(vlan=10)/Dot1Q(vlan=20)/IP(src="{}", dst="{}")/UDP(dport={})'
    # Filtre après dissection : le noyau a déjà retiré l'étiquette externe des
    # données quand le filtre BPF de la socket s'exécute (cf. agent.sniff).
    assert sniffed(topology, None, [qinq.format(CLIENT4, FW4, 10)], udp_dport=10) == 1, "témoin : trame autorisée vue"
    assert sniffed(topology, None, [qinq.format(CLIENT4, FW4, 9)], udp_dport=9) == 0


def test_vlan_matcher(lfw, topology, scapy_available):
    """M6 (ABI v7) : `vlan N` matche le tag externe, `cvlan` le C-tag QinQ,
    `vlan none` le non-taggé — le reste tombe en policy drop."""
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "v10"  allow vlan 10 udp dport 53;
            rule "cv20" allow cvlan 20 udp dport 54;
            rule "untagged" allow vlan none udp dport 55;
        }}
    """)
    def udp(port, *tags):
        # tags[0] = externe (802.1ad si QinQ, sinon 802.1Q), tags[1] = interne
        # NB : {t} APRÈS la parenthèse fermante d'Ether — sinon scapy le
        # prend comme argument dst= et la trame part SANS tag.
        if len(tags) >= 2:
            t = f'/Dot1AD(vlan={tags[0]})/Dot1Q(vlan={tags[1]})'
        elif len(tags) == 1:
            t = f'/Dot1Q(vlan={tags[0]})'
        else:
            t = ""
        return f'Ether(dst="ff:ff:ff:ff:ff:ff"){t}/IP(src="{CLIENT4}", dst="{FW4}")/UDP(sport=40000, dport={port})/Raw(b"x" * 8)'
    assert sniffed(topology, None, [udp(53, 10)], udp_dport=53) == 1, "vlan 10 → admis"
    assert sniffed(topology, None, [udp(53, 20)], udp_dport=53) == 0, "vlan 20 sur port 53 → policy drop"
    assert sniffed(topology, None, [udp(54, 30, 20)], udp_dport=54) == 1, "QinQ cvlan 20 → admis"
    assert sniffed(topology, None, [udp(55)], udp_dport=55) == 1, "non taggé → admis (vlan none)"
    assert sniffed(topology, None, [udp(55, 10)], udp_dport=55) == 0, "taggé sur port 55 → policy drop"


def test_tcp_flags_reach_fw(lfw, topology, scapy_available):
    """Un SYN forgé vers un port autorisé passe ; vers un port filtré, non."""
    lfw.load(f'{CHAIN} {{ policy drop; rule allow tcp dport 22; }}')
    syn = lambda port: f'{eth(FW4)}/TCP(sport=40000, dport={port}, flags="S")'
    assert sniffed(topology, f"tcp and dst host {FW4}", [syn(22)]) == 1
    assert sniffed(topology, f"tcp and dst host {FW4}", [syn(23)]) == 0


def test_tcp_flags_matcher(lfw, topology, scapy_available):
    """`flags` : tous les flags du masque doivent être posés — anti-scan de
    type SYN+FIN (invisible en état NEW), et RST client bloqué."""
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "scan"   drop tcp flags fin|syn;
            rule "reset"  drop tcp flags rst;
            rule "ok"     allow;
        }}
    """)
    synfin = f'{eth(FW4)}/TCP(sport=40000, dport=22, flags="SF")'
    rst = f'{eth(FW4)}/TCP(sport=40000, dport=22, flags="R")'
    plain = f'{eth(FW4)}/TCP(sport=40000, dport=22, flags="S")'
    assert sniffed(topology, f"tcp and dst host {FW4}", [synfin]) == 0, "SYN+FIN : scan rejeté"
    assert sniffed(topology, f"tcp and dst host {FW4}", [rst]) == 0, "RST : rejeté"
    assert sniffed(topology, f"tcp and dst host {FW4}", [plain]) == 1, "SYN seul : passe"


def test_icmp_type_matcher(lfw, topology, scapy_available):
    """`icmp type N [code M]` : `type N` seul matche toute valeur de code ;
    `code M` explicite resserre."""
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "ping"    allow icmp type echo-request;
            rule "unreach" allow icmp type dest-unreachable code 0;
        }}
    """)
    ping = f'{eth(FW4)}/ICMP(type=8, id=1, seq=1)/Raw(b"lfwall")'
    ts = f'{eth(FW4)}/ICMP(type=13, id=1, seq=1)/Raw(b"lfwall")'
    # ICMP erreur : type 3 (dest-unreachable) citant un UDP d'origine (UDP).
    err0 = f'{eth(FW4)}/ICMP(type=3, code=0)/IP(src="{FW4}", dst="{CLIENT4}")/UDP(sport=9, dport=9)'
    err1 = f'{eth(FW4)}/ICMP(type=3, code=1)/IP(src="{FW4}", dst="{CLIENT4}")/UDP(sport=9, dport=9)'
    assert sniffed(topology, f"icmp and dst host {FW4}", [ping]) == 1, "echo-request : admis"
    assert sniffed(topology, f"icmp and dst host {FW4}", [ts]) == 0, "timestamp : rejeté"
    assert sniffed(topology, f"icmp and dst host {FW4}", [err0]) == 1, "type 3 code 0 : admis (règle code 0)"
    assert sniffed(topology, f"icmp and dst host {FW4}", [err1]) == 0, "type 3 code 1 : rejeté (code précis)"


def test_fragment_matcher(lfw, topology, scapy_available):
    """`fragment` / `not fragment` : les fragments non initiaux (sans ports)
    sont traités explicitement, pas laissés au silence de la policy."""
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "frags" drop fragment;
            rule "ok"    allow not fragment;
        }}
    """)
    def udp(frag, mf):
        # eth() pose déjà la couche IP : on y injecte proto/flags/frag par
        # replace (un second /IP(...) serait un paquet IP-in-IP, dont le XDP
        # ne verrait que l'en-tête externe — jamais de fragment).
        fl = '"MF"' if mf else '""'
        ip = eth(FW4).replace("IP(", f'IP(proto=17, flags={fl}, frag={frag}, ')
        return f'{ip}/UDP(sport=40000, dport=53)/Raw(b"x" * 16)'

    # Fragment non initial (offset 8) : le BPF tcpdump « udp » (offset == 0) ne
    # le voit jamais — on compte sur TOUS les IP pour être net.
    assert sniffed(topology, f"ip and dst host {FW4}", [udp(8, True)]) == 0, "fragment non initial : rejeté"
    assert sniffed(topology, f"ip and dst host {FW4}", [udp(0, True)]) == 1, \
        "premier fragment (offset 0, MF) : admis par « not fragment »"

    # Face IPv6 (S11) : derrière IPv6ExtHdrFragment, un fragment non initial
    # (offset 1 × 8 o, MF) n'a pas de ports (le parseur s'arrête à l'en-tête
    # Fragment, cf. l'option (i) du § 6.2) — il ne matche pas plus les règles
    # à ports qu'en v4 et retombe en policy drop. Le premier fragment (offset
    # 0) a ses ports : « not fragment » l'admet.
    base6 = f'Ether(dst="ff:ff:ff:ff:ff:ff")/IPv6(src="{CLIENT6}", dst="{FW6}")'
    flt6 = f"ip6 and dst host {FW6}"
    frag6 = 'IPv6ExtHdrFragment(offset={}, m=1, nh=17)/UDP(sport=40000, dport=53)/Raw(b"x" * 16)'
    # NB : l'offset scapy est le champ brut en unités de 8 octets (comme le
    # `frag` v4 ci-dessus) — 8 = 64e octet, non initial ; 0 = premier fragment.
    assert sniffed(topology, flt6, [f"{base6}/{frag6.format(8)}"]) == 0, \
        "fragment non initial v6 : ports nuls, aucune règle à ports ne matche → policy drop"
    assert sniffed(topology, flt6, [f"{base6}/{frag6.format(0)}"]) == 1, \
        "premier fragment v6 : ses ports sont vus, « not fragment » l'admet"


# --- S13 (audit) : taille mensongère de l'en-tête ------------------------------------


def test_tot_len_mensonger_v4(lfw, topology, scapy_available):
    """S13 : `len` suit la trame réelle, jamais le tot_len que l'émetteur
    contrôle — une règle `len 1000..65535` ne doit pas mordre sur une
    petite trame qui ment sur sa taille."""
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "long" drop len 1000..65535;
            rule "ok"   allow udp dport 5353;
        }}
    """)
    # tot_len=65000 sur une trame de 54+16 o : avant S13, p->len valait le
    # mensonge et la règle « long » l'abattait ; après, la valeur bornée
    # (~44 o L3) ne tombe dans aucune plage haute.
    # scapy 2.8 : le champ IP s'appelle `len` (pas `tot_len`) ; la valeur
    # explicite survit à la sérialisation (vérifié) : le mensonge part sur le fil.
    mensonge = f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}", len=65000)/UDP(sport=40000, dport=5353)/Raw(b"x" * 16)'
    assert sniffed(topology, f"ip and dst host {FW4}", [mensonge]) == 1, \
        "tot_len mensonger : la plage haute ne doit pas mordre sur une petite trame"

    # Variante ihl=15 : 40 o d'options réels ⇒ l'en-tête fait vraiment 60 o
    # (pas d'ihl « déclaré » que scapy renégocierait), les ports restent dans
    # la trame : la taille suivie est la trame réelle (~84 o), jamais le
    # tot_len mensonger, et aucun accès ne sort des octets présents.
    ihl15 = f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}", len=65000, options=[Raw(b"\\x00" * 40)])/UDP(sport=40000, dport=5353)/Raw(b"x" * 16)'
    assert sniffed(topology, f"ip and dst host {FW4}", [ihl15]) == 1, \
        "tot_len mensonger + ihl 15 (60 o d'en-tête) : la taille reste la trame réelle, jamais un proche de 65000"


def test_payload_len_mensonger_v6(lfw, topology, scapy_available):
    """S13 : jumbogram v6 — payload_len 65535 donne 65575 octets revendiqués,
    qui s'enroulaient en 39 en __u16 avant S13 (la plage 38..40 piégeait le
    wrapping) : la taille 32 bits plafonnée à la trame rend le mensonge
    inoffensif, dans les deux sens."""
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "enveloppe" drop len 38..40;
            rule "ok"        allow udp dport 5353;
        }}
    """)
    jumbo = f'Ether(dst="ff:ff:ff:ff:ff:ff")/IPv6(src="{CLIENT6}", dst="{FW6}", plen=65535)/UDP(sport=40000, dport=5353)/Raw(b"x" * 16)'
    assert sniffed(topology, f"ip6 and dst host {FW6}", [jumbo]) == 1, \
        "plen 65535 : la valeur enveloppée (39) ne doit plus piéger la plage 38..40 ; la trame réelle (~64 o) passe par « ok »"


# --- Table de flows (6.2) : state, conns ----------------------------------------------


def test_state_new_and_established(lfw, topology, servers):
    servers(tcp=[22])
    lfw.load(f'{CHAIN} {{ policy drop; rule "estab" allow tcp state new | established; }}')
    assert connects(topology, 22)


def test_replies_to_outgoing_connections_are_established(lfw, topology):
    """Le TC egress enregistre la connexion sortante : son SYN-ACK entrant est
    `established`. Sans ce suivi, il serait `invalid` (TCP non-SYN sans flow)."""
    topology.client.spawn("tcp_server", ports=[8080])
    lfw.load(f'{CHAIN} {{ policy drop; rule "replies" allow state established; }}')
    assert topology.fw.agent("tcp_connect", host=CLIENT4, port=8080)["ok"], "réponse à une connexion sortante"
    topology.fw.spawn("tcp_server", ports=[22])
    assert not connects(topology, 22), "connexion entrante non sollicitée : new → policy drop"


def test_icmp_error_is_related(lfw, topology):
    """Port UDP fermé côté client : l'ICMP « port injoignable » cite la flow
    sortante → `related` → la socket voit « refusé », pas un timeout."""
    lfw.load(f'{CHAIN} {{ policy drop; rule "back" allow state established | related; }}')
    r = topology.fw.agent("udp_query", host=CLIENT4, port=9999, timeout=1.5)
    assert r.get("refused"), f"erreur ICMP related acceptée : {r}"

    lfw.load(f'{CHAIN} {{ policy drop; rule "back" allow state established; }}', name="no-related")
    r = topology.fw.agent("udp_query", host=CLIENT4, port=9999, timeout=1.5)
    assert not r.get("refused"), f"sans `related`, l'erreur ICMP est filtrée : {r}"


def test_icmpv6_error_citing_extensions_is_not_related(lfw, topology, scapy_available):
    """S12 (audit) : `parse_inner` ne traverse pas les en-têtes d'extension de
    l'en-tête IPv6 cité par une erreur ICMPv6 — avec un Hop-by-Hop devant le
    TCP, le 5-tuple interne est n'importe quoi : la flow (pourtant réelle)
    n'est pas retrouvée et l'erreur est classée `invalid` → policy drop.
    Comportement fail-closed assumé (décision D21/S12) : on préfère filtrer
    une erreur légitime plutôt que d'admettre une erreur dont le protocole
    interne est deviné."""
    lfw.load(f'{CHAIN} {{ policy drop; rule "rel" allow state established | related; }}')

    # Flow réelle fw→client (connue des deux côtés, ports fixes) : le TC
    # egress enregistre le SYN sortant, le SYN-ACK entrant marque `replied`.
    topology.client.spawn("tcp_server", ports=[22])
    assert topology.fw.agent("tcp_connect", host=CLIENT6, port=22, sport=41000)["ok"], \
        "témoin : la connexion sortante s'établit (established)"

    quad = f'IPv6(src="{FW6}", dst="{CLIENT6}")/TCP(sport=41000, dport=22, flags="S")'
    err = f'Ether(dst="ff:ff:ff:ff:ff:ff")/IPv6(src="{CLIENT6}", dst="{FW6}")/ICMPv6DestUnreach()/{quad}'
    flt = f"icmp6 and dst host {FW6}"

    # Témoin : l'en-tête cité sans extension cite la flow existante → related.
    assert sniffed(topology, flt, [err]) == 1, \
        "témoin : l'erreur ICMPv6 citant la flow est acceptée (related)"

    # S12 : le même cité enrobé d'un Hop-by-Hop — le parseur s'arrête, les
    # ports internes sont déchets, la flow n'est pas retrouvée → invalid → drop.
    err_eh = err.replace("ICMPv6DestUnreach()", "ICMPv6DestUnreach()/IPv6ExtHdrHopByHop(nh=6)")
    assert sniffed(topology, flt, [err_eh]) == 0, \
        "S12 : en-tête cité à extensions → pas `related` (fail-closed, jamais de 5-tuple deviné)"


def test_invalid_tcp_dropped(lfw, topology, scapy_available):
    lfw.load(f'{CHAIN} {{ policy allow; rule "no-invalid" drop state invalid; }}')
    # Ports source distincts : le SYN ouvre une flow (et le RST de réponse la
    # marque vue dans les deux sens) — l'ACK doit viser une flow inexistante.
    seg = '{}/TCP(sport={}, dport=22, flags="{}")'
    flt = f"tcp and dst host {FW4}"
    assert sniffed(topology, flt, [seg.format(eth(FW4), 40001, "S")]) == 1, "SYN sans flow : new"
    assert sniffed(topology, flt, [seg.format(eth(FW4), 40002, "A")]) == 0, "ACK sans flow : invalid"


def test_conns_scan_detection(lfw, topology, servers):
    servers(tcp=[22])
    lfw.load(f'{CHAIN} {{ policy allow; rule "scan" drop tcp conns 3/s; }}')
    results = [connects(topology, 22, timeout=0.3) for _ in range(10)]
    assert all(results[:3]), f"les 3 premières connexions passent : {results}"
    assert not any(results[4:]), f"au-delà de 3 connexions/s, la règle droppe : {results}"


# --- Hook egress (TC) -----------------------------------------------------------------


def test_egress_chain(lfw, topology):
    topology.client.spawn("tcp_server", ports=[8081, 8082])
    lfw.load(f'egress on "{FW_IF}" {{ policy allow; rule "no-8081" drop tcp dport 8081; }}')
    assert not topology.fw.agent("tcp_connect", host=CLIENT4, port=8081)["ok"], "sortie vers 8081 filtrée"
    assert topology.fw.agent("tcp_connect", host=CLIENT4, port=8082)["ok"]
    status = json.loads(lfw.cli("status", "--json").stdout)
    assert any(i["iface"] == FW_IF and i["hook"] == "egress" for i in status["interfaces"]), status


# --- Routage (3.11, M2) : redirection XDP avant pare-feu ----------------------------

ROUTED_NET = "10.78.0.0/24"
ROUTED_NET6 = "fd78::/64"
CLIENTS_NET = "10.77.0.0/24"
CLIENTS_NET6 = "fd77::/64"


def forwards_v4(topology, host=SRV4):
    return topology.client.agent("ping", host=host)["received"] > 0


def forwards_v6(topology, host=SRV6):
    return topology.client.agent("ping", host=host)["received"] > 0


def test_route_mark_and_forward(lfw, topology):
    """3.11 : la première route matchante marque le paquet (évaluée avant les
    chaînes) ; le verdict d'acceptation applique la marque — redirection XDP
    dans les deux sens. (ip_forward actif est requis : bpf_fib_lookup rend
    FWD_DISABLED sinon ; la preuve que lfwall garde la décision est faite par
    test_drop_never_redirects, qui laisse le noyau capable et bloque quand
    même.)"""
    lfw.load(f"""
        route "to-srv"     to {ROUTED_NET} via "{FWS_IF}";
        route "to-clients" to {CLIENTS_NET} via "{FW_IF}";
        ingress on "{FW_IF}"  {{ policy drop; rule "vers-srv" allow to {ROUTED_NET}; }}
        ingress on "{FWS_IF}" {{ policy drop; rule "vers-clients" allow to {CLIENTS_NET}; }}
    """)
    assert forwards_v4(topology), f"pas de redirection XDP (aller-retour)\n{lfw.daemon_log()}"
    stats = json.loads(lfw.cli("stats", "--json").stdout)
    redirs = {r["route"]: r["packets"] for r in stats["redirects"]}
    assert redirs.get("to-srv", 0) >= 1 and redirs.get("to-clients", 0) >= 1, \
        f"expected XDP redirect counters in both directions, got {stats['redirects']}"


def test_drop_never_redirects(lfw, topology):
    """3.7.7 / 3.11 (ATTRAIBUTION) : le noyau PEUT transférer (ip_forward=1,
    routes présentes), lfwall doit s'y opposer : policy drop → rien ne passe,
    même-route appariée. Le firewall est le décideur, pas le noyau."""
    topology.fw.exec("sysctl", "-w", "net.ipv4.ip_forward=1")
    lfw.load(f"""
        route "to-srv" to {ROUTED_NET} via "{FWS_IF}";
        ingress on "{FW_IF}"  {{ policy drop; }}
        ingress on "{FWS_IF}"  {{ policy drop; }}
    """)
    assert not forwards_v4(topology), "un drop ne doit jamais rediriger (drop gagne sur le routage)"
    assert not forwards_v6(topology)


def test_no_matching_route_falls_through_to_kernel(lfw, topology):
    """3.11 : aucune route matchée → XDP_PASS, routage standard du noyau
    (inopérant tant que ip_forward est coupé ; il reprend ensuite)."""
    topology.fw.exec("sysctl", "-w", "net.ipv4.ip_forward=0")
    lfw.load(f"""
        route "autre" to 10.99.0.0/16 via "{FWS_IF}";
        ingress on "{FW_IF}" {{ policy drop; rule "tout" allow; }}
    """)
    assert not forwards_v4(topology), "XDP_PASS sans forwarding noyau : rien ne passe"
    topology.fw.exec("sysctl", "-w", "net.ipv4.ip_forward=1")
    assert forwards_v4(topology), "XDP_PASS : le noyau route quand ip_forward est actif"


def test_route_with_gateway_next_hop(lfw, topology):
    """3.11 : `gateway IP` — MAC résolue dans la table de voisins au
    chargement ; le next-hop remplace la destination dans la résolution FIB."""
    lfw.load(f"""
        route "to-srv"     to {ROUTED_NET} gateway {SRV4} via "{FWS_IF}";
        route "to-clients" to {CLIENTS_NET} via "{FW_IF}";
        ingress on "{FW_IF}"  {{ policy drop; rule "ok" allow to {ROUTED_NET}; }}
        ingress on "{FWS_IF}" {{ policy drop; rule "ok2" allow to {CLIENTS_NET}; }}
    """)
    assert forwards_v4(topology), f"passerelle non appliquée\n{lfw.daemon_log()}"


def test_route_gateway_unresolved_rejected(lfw):
    """3.11 : une gateway sans entrée de voisin = erreur de chargement."""
    r = lfw.load(f"""
        route "to-srv" to {ROUTED_NET} gateway 10.78.0.99 via "{FWS_IF}";
        ingress on "{FW_IF}" {{ policy drop; rule "ok" allow to {ROUTED_NET}; }}
    """, check=False)
    assert r.returncode != 0, "gateway sans voisin : le chargement doit échouer"
    assert "voisin" in (r.stdout + r.stderr), r.stdout + r.stderr


def test_route_ipv6(lfw, topology):
    """3.11 en IPv6 : mêmes mécaniques, voisinage ND résolu au chargement."""
    lfw.load(f"""
        route "v6-srv" to {ROUTED_NET6} via "{FWS_IF}";
        route "v6-cli" to {CLIENTS_NET6} via "{FW_IF}";
        ingress on "{FW_IF}"  {{ policy drop; rule "ok" allow to {ROUTED_NET6}; }}
        ingress on "{FWS_IF}" {{ policy drop; rule "ok2" allow to {CLIENTS_NET6}; }}
    """)
    assert forwards_v6(topology), f"redirection IPv6 operante ?\n{lfw.daemon_log()}"
    stats = json.loads(lfw.cli("stats", "--json").stdout)
    redirs = {r["route"]: r["packets"] for r in stats["redirects"]}
    assert redirs.get("v6-srv", 0) >= 1 and redirs.get("v6-cli", 0) >= 1, \
        f"expected IPv6 XDP redirect counters in both directions, got {stats['redirects']}"


# --- Couverture ajoutée (revue) : policy inspect, ordre des routes, robustesse du protocole ---

POLICY_DROP = """\
    --!strict
    function policy_ingress(pkt)
        return true
    end
"""

POLICY_ALLOW = """\
    --!strict
    function policy_ingress(pkt)
        return false
    end
"""


def test_policy_inspect(lfw, topology, servers):
    """3.6 : `policy inspect` — les événements sans règle (rule_id=0) sont
    résolus en `policy_<chaîne>` (ici policy_ingress, chaîne anonyme)."""
    servers(tcp=[22])
    lfw.load(f"""
        {CHAIN} {{
            policy inspect with limit 100/s;
        }}
    """, script=POLICY_DROP)
    assert not connects(topology, 22, timeout=4.0), "policy inspect drop : refusé"
    # Le chemin policy-inspect ne lit pas le cache de verdicts (3.7 : seul le
    # candidat inspect y passe) : chaque paquet ré-escalade — d'où le `with
    # limit` obligatoire. Ici on-miss allow pour que la connexion aboutisse.
    lfw.load(f"""
        {CHAIN} {{
            policy inspect with limit 100/s, on-miss allow;
        }}
    """, script=POLICY_ALLOW, name="allow")
    ok, _ = connect_timed(topology, 22, timeout=4.0)
    assert ok, f"policy inspect allow : accepté\n{lfw.daemon_log()}"


def test_routes_first_match_wins(lfw, topology):
    """3.11 : la première route matchante (ordre de fusion) l'emporte — la
    seconde, plus large et via l'interface d'arrivée, ne doit pas gagner."""
    lfw.load(f"""
        route "host" to 10.78.0.2/32 via "{FWS_IF}";
        route "all"  to 10.78.0.0/24 via "{FW_IF}";
        ingress on "{FW_IF}"  {{ policy drop; rule "ok" allow to 10.78.0.0/24; }}
        ingress on "{FWS_IF}" {{ policy drop; rule "ok2" allow to 10.77.0.0/24; }}
    """)
    assert forwards_v4(topology), "la route /32 (première) doit l'emporter sur la /24"


def test_control_protocol_rejects_garbage(lfw, topology):
    """Robustesse : une trame de contrôle absurde est rejetée, le démon
    continue de servir normalement ensuite."""
    import socket as socketlib
    s = socketlib.socket(socketlib.AF_UNIX, socketlib.SOCK_STREAM)
    s.connect(str(lfw.socket))
    s.sendall(b"\xff\xff\xff\xff" + b"garbage" * 10)  # longueur 4 GiB > borne
    s.close()
    s = socketlib.socket(socketlib.AF_UNIX, socketlib.SOCK_STREAM)
    s.connect(str(lfw.socket))
    s.sendall((999).to_bytes(4, "little") + b"pas du json")  # trame valide, JSON invalide
    s.close()
    # Le démon répond toujours aux requêtes valides.
    lfw.load(f'{CHAIN} {{ policy allow; }}', name="after-garbage")
    out = lfw.cli("status", "--json")
    assert json.loads(out.stdout)["schema"] == 1
    assert "requête rejetée" in lfw.daemon_log()


def test_concurrent_loads_are_serialized(lfw, topology):
    """Le mutex de dispatch sérialise les commandes mutantes : 4 `load`
    parallèles réussissent toutes, l'état reste cohérent."""
    import threading
    codes = []
    def go(i):
        codes.append(lfw.cli("load", lfw.workdir / f"c{i}.fw", check=False).returncode)
        # chaque thread prépare son fichier avant
    for i in range(4):
        (lfw.workdir / f"c{i}.fw").write_text(f'ingress on "{FW_IF}" {{ policy allow; rule "r{i}" allow tcp dport {2000 + i}; }}')
    ts = [threading.Thread(target=go, args=(i,)) for i in range(4)]
    for t in ts: t.start()
    for t in ts: t.join()
    assert codes == [0, 0, 0, 0], f"loads concurrents : {codes}\n{lfw.daemon_log()}"
    out = lfw.cli("status", "--json")
    assert json.loads(out.stdout)["schema"] == 1


# --- M3 : zero-trust default-deny ----------------------------------------------------

WHITELIST_BOTH = f"""
    ingress on "{FW_IF}"  {{ policy allow; }}
    ingress on "{FWS_IF}" {{ policy allow; }}
    egress on "{FW_IF}"  {{ policy allow; }}
    egress on "{FWS_IF}" {{ policy allow; }}
"""


def test_default_drop_blocks_everything(lfw, topology):
    """M3 : `default drop` — tout est refusé sur les deux hooks, toutes les
    interfaces du périmètre (le programme est attaché partout : sans lui le
    noyau laisserait passer). `lo` reste hors périmètre ; le démon tient bon."""
    topology.fw.exec("sysctl", "-w", "net.ipv4.ip_forward=1")
    lfw.load(f"""
        default drop;
    """)
    assert not forwards_v4(topology), "default drop : rien ne doit traverser"
    assert not forwards_v6(topology)
    # `lo` n'est jamais attaché : le trafic local du netns passe toujours.
    assert topology.fw.agent("ping", host="127.0.0.1")["received"] > 0
    # Le démon reste maître de son socket malgré le default-deny.
    assert json.loads(lfw.cli("status", "--json").stdout)["schema"] == 1


def test_default_drop_with_whitelists_forwards(lfw, topology):
    """M3 : avec `default drop`, seules les chaînes/appariements explicites
    rouvrent le réseau — ici les deux liens, les deux hooks."""
    lfw.load(f"""
        default drop;
        {WHITELIST_BOTH}
    """)
    assert forwards_v4(topology), f"les listes blanches doivent rouvrir le réseau\n{lfw.daemon_log()}"


def test_default_drop_egress_zero_trust(lfw, topology):
    """M3 (nœud du zero-trust) : l'arrivée est autorisée mais la SORTIE non —
    la réponse est tuée par le défaut egress du démon, alors même que le noyau
    pourrait la transférer (ip_forward actif)."""
    topology.fw.exec("sysctl", "-w", "net.ipv4.ip_forward=1")
    lfw.load(f"""
        default drop;
        ingress on "{FW_IF}"  {{ policy allow; }}
        ingress on "{FWS_IF}" {{ policy allow; }}
    """)
    assert not forwards_v4(topology), "défaut egress drop : la réponse doit mourir (le noyau ne doit pas gagner)"
    assert not forwards_v6(topology)


def test_default_allow(lfw, topology):
    """M3 : `default allow` — le défaut ingress passe de drop à allow : le
    trafic traverse sans aucune chaîne déclarée."""
    topology.fw.exec("sysctl", "-w", "net.ipv4.ip_forward=1")
    lfw.load(f"""
        default allow;
    """)
    assert forwards_v4(topology), "default allow : pas de chaîne, tout passe"


# --- M4.1 : observabilité (stats + monitor) ----------------------------------------


def test_stats_and_monitor(lfw, topology, servers):
    """M4.1 : `stats --json` expose les compteurs noyau avec les noms de règles
    résolus via l'IR actif ; `monitor --max N --jsonl` stream les événements de
    log (règle `with log` et policy `with log`)."""
    servers(tcp=[22])
    lfw.load(f"""
        {CHAIN} {{
            policy drop with log;
            rule "ssh" allow tcp dport 22 with log;
        }}
    """)
    assert connects(topology, 22), "le port 22 est admis (et loggué)"
    assert not connects(topology, 23), "le port 23 tombe en policy drop (loggué)"

    st = json.loads(lfw.cli("stats", "--json").stdout)
    counters = st["counters"]
    ssh = next((c for c in counters if c.get("label") and "ssh" in c["label"]), None)
    assert ssh and ssh["packets"] >= 1, f"compteur de la règle « ssh » : {counters}"
    pol = next((c for c in counters if c.get("label") and "policy" in c["label"]), None)
    assert pol and pol["packets"] >= 1, f"compteur de la policy : {counters}"

    # monitor en arrière-plan : collecte jusqu'à 25 événements OU 2 s sans
    # événement (--idle) — la regla « ssh » peut en émettre plusieurs
    # (retransmissions du SYN de connect()).
    mon = topology.fw.popen(LFWALL, "monitor", "--max", "25", "--idle", "2", "--jsonl", env=lfw.env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.3)  # laisser le stream s'établir côté démon
    assert connects(topology, 22)
    assert not connects(topology, 23)
    out, _ = mon.communicate(timeout=15)
    lines = [json.loads(l) for l in out.strip().splitlines() if l.strip()]
    assert lines, "aucun événement reçu du stream monitor"
    rules = {l["rule"] for l in lines}
    assert any("ssh" in r for r in rules), f"événement de la règle ssh : {lines}"
    assert any(r.startswith("policy_") for r in rules), f"événement de policy : {lines}"
    assert all(l["verdict"] in ("allow", "drop") and l["iface"] == FW_IF for l in lines)

    # Filtre --rule : seul l'événement « ssh » passe.
    mon = topology.fw.popen(LFWALL, "monitor", "--max", "1", "--idle", "3", "--jsonl", "--rule", "ssh",
                            env=lfw.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.3)
    assert connects(topology, 22)
    out, _ = mon.communicate(timeout=15)
    lines = [json.loads(l) for l in out.strip().splitlines() if l.strip()]
    assert len(lines) == 1 and "ssh" in lines[0]["rule"], f"filtre --rule : {lines}"


def test_fw_set_from_luau(lfw, topology, servers):
    """D6 : `fw.set("blocklist"):add(pkt.ip.src)` dans le script Luau ajoute
    l'IP au set dynamique ; la règle `from blocklist` bloque ensuite sans
    repasser par le slow path (compteur « ban » > 0 dans stats)."""
    servers(tcp=[22])
    lfw.load(f"""
        set blocklist = {{}} dynamic;
        {CHAIN} {{
            policy drop;
            rule "ban"   drop from blocklist;
            rule "probe" inspect tcp dport 22 with limit 100/s;
        }}
    """, script=SCRIPT_BAN)
    assert not connects(topology, 22, timeout=4.0), "1er contact : inspect → drop + ban"
    assert not connects(topology, 22, timeout=4.0), "ensuite : la règle « ban » prend le relais"
    st = json.loads(lfw.cli("stats", "--json").stdout)
    ban = next((c for c in st["counters"] if c.get("label") and "ban" in c["label"]), None)
    assert ban and ban["packets"] >= 1, f"compteur de la règle « ban » : {st['counters']}"


def test_reject_sends_rst(lfw, topology, servers):
    """M8 (10.1) : `reject` répond activement — un SYN vers un port rejecté
    reçoit un RST (la connexion échoue vite, et le sniffer voit le RST)."""
    servers(tcp=[22, 23])
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "ssh"  allow tcp dport 22;
            rule "telnet" reject tcp dport 23;
        }}
    """)
    assert connects(topology, 22), "port 22 admis"
    assert not connects(topology, 23, timeout=2.0), "port 23 rejecté (RST)"
    # Le RST forgé par le pare-feu est visible côté client.
    sniffer = topology.client.spawn("sniff", iface=CLIENT_IF,
                                     bpf_filter=f"tcp and src host {FW4} and tcp[tcpflags] & 0x04 != 0", timeout=3.0)
    time.sleep(0.3)
    assert not connects(topology, 23, timeout=2.0)
    out, _ = sniffer.communicate(timeout=10)
    n = json.loads(out.strip().splitlines()[-1])["count"]
    assert n >= 1, "aucun RST reçu du pare-feu"


def test_reject_tagged_frame_dropped_no_forged_reply(lfw, topology, servers, scapy_available):
    """S3 (audit) : une trame 802.1Q/QinQ vers un service en verdict `reject`
    est droppée — reject_send suppose que oe+14 est l'en-tête IP, ce sont en
    réalité les octets TCI des étiquettes : toute réponse forgée dériverait
    d'octets contrôlés par l'émetteur. Décision verrouillée : « reject sur
    trame étiquetée = drop » (fail-closed), le compteur de la règle compte le
    drop. Le chemin non tagué reste inchangé (contrôle : RST bien forgé)."""
    servers(tcp=[23])
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "telnet" reject tcp dport 23;
        }}
    """)

    # Contrôle : trame NON taguée → le retour non tagué, inchangé : RST bien forgé (M8).
    ctrl = f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")/TCP(sport=40010, dport=23, flags="S")'
    sniffer = topology.client.spawn("sniff", iface=CLIENT_IF,
                                    bpf_filter=f"tcp and src host {FW4}", timeout=2.0)
    time.sleep(0.3)
    topology.client.agent("send", iface=CLIENT_IF, packets=[ctrl])
    out, _ = sniffer.communicate(timeout=10)
    n = json.loads(out.strip().splitlines()[-1])["count"]
    assert n >= 1, "contrôle : le reject non tagué doit toujours forger son RST"

    c0 = int(next((c for c in json.loads(lfw.cli("stats", "--json").stdout)["counters"]
                   if (c.get("label") or "").endswith("« telnet »")), {"packets": 0})["packets"])

    # Trames taguées (QinQ 802.1ad+802.1Q, puis 802.1Q seule) : la règle
    # `reject` matche sur le L4 interne (le parseur traverse ≤ 2 étiquettes)
    # mais la réponse doit être un drop silencieux — AUCUNE trame (RST/ICMP
    # forgé des octets TCI, ni SYN-ACK du serveur via un passage) ne doit
    # revenir. Tags APRÈS la parenthèse d'Ether() (cf. « Lessons learned »).
    qinq = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/Dot1AD(vlan=10)/Dot1Q(vlan=20)'
            f'/IP(src="{CLIENT4}", dst="{FW4}")/TCP(sport=40011, dport=23, flags="S")')
    tagged = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/Dot1Q(vlan=30)'
              f'/IP(src="{CLIENT4}", dst="{FW4}")/TCP(sport=40012, dport=23, flags="S")')
    for name, pkt in (("QinQ", qinq), ("802.1Q", tagged)):
        sniffer = topology.client.spawn("sniff", iface=CLIENT_IF, bpf_filter="tcp", timeout=2.0)
        time.sleep(0.3)
        topology.client.agent("send", iface=CLIENT_IF, packets=[pkt])
        out, _ = sniffer.communicate(timeout=10)
        n = json.loads(out.strip().splitlines()[-1])["count"]
        assert n == 0, f"trame {name} sur service rejecté : aucune réponse forgée attendue"

    st = json.loads(lfw.cli("stats", "--json").stdout)["counters"]
    tel = next((c for c in st if (c.get("label") or "").endswith("« telnet »")), None)
    assert tel and int(tel["packets"]) >= c0 + 2, \
        f"les trames taguées doivent compter comme drops de la règle ({c0} → {tel})"
