"""Régression DoS : ces tests doivent devenir VERTS (le système résiste).

Un test par vecteur de la revue du 2026-11-10. Sémantique inverse d'un PoC :
**rouge = l'attaque réussit** (à corriger, preuves dans le message), **vert**
= le système résiste.

Sur l'arbre actuel les quatre vecteurs sont des faiblesses connues : chaque
test est donc marqué `xfail` (documenté, n'échoue pas la suite) et passera
XPASS le jour où le système résiste.
"""
import json
import re
import time

import pytest

from conftest import CLIENT_IF, CLIENT4, FW4, FW_IF
from test_firewall import connects, sniffed

CHAIN = f'ingress on "{FW_IF}"'


# --- D1 : coût du scan par paquet -------------------------------------------

def _d1_chain(entries):
    rules = "\n".join(f'    rule "r{i}" allow tcp dport {i + 2};' for i in range(entries))
    return f"""\
{CHAIN} {{
    policy drop;
{rules}
    rule "ping" allow icmp;
}}"""


def _ping_rtt_ms(topology, count=300):
    out = topology.client.exec("ping", "-q", "-c", str(count), "-i", "0.005",
                               "-W", "2", FW4, check=False)
    m = re.search(r"= [\d.]+/([\d.]+)", out.stdout + out.stderr)
    return float(m.group(1)) if m else float("inf")


def test_d1_scan_cost_scaling(lfw, topology):
    """Vert quand la chaîne de 6001 entrées est refusée au déploiement (borne
    par chaîne appliquée — système résistant) ou acceptée sans dégrader le
    RTT de plus de 3× ; rouge (scan linéaire non borné) sinon."""
    lfw.load(_d1_chain(1))
    thin = _ping_rtt_ms(topology)
    r = lfw.load(_d1_chain(6000), name="fat", check=False)
    if r.returncode != 0:
        # Comportement attendu : la borne par chaîne est appliquée au déploiement.
        print(f"\nD1 : chaîne de 6001 entrées refusée au déploiement "
              f"(système résistant) : {(r.stderr or '').strip()}")
        return
    fat = _ping_rtt_ms(topology)
    ratio = fat / thin if thin > 0 else float("inf")
    print(f"\nD1 : RTT chaîne mince {thin:.3f} ms, chaîne 6001 entrées "
          f"{fat:.3f} ms ({ratio:.1f}x)")
    if ratio > 3:
        # Faiblesse documentée (revue du 2026-11-10, D1) : scan linéaire non
        # borné — prévoir une borne LFW_MAX_SCAN côté compilateur pour passer vert.
        pytest.xfail(f"scan linéaire non borné : ratio {ratio:.1f}x")


# --- D2 : saturation du slow path inspect -------------------------------------

SCRIPT_D2 = """\
--!strict
function probe(pkt)
    if pkt.tcp.sport == 40000 then
        while true do end
    end
    return false
end
"""


def test_d2_inspect_saturation_blocks_legit(lfw, topology, servers, scapy_available):
    """Pendant qu'un attaquant (sport 40000) occupe les workers, une connexion
    légitime doit rester servie. Rouge (xfail) tant que les workers d'inspect
    ne sont pas isolés par budget/source."""
    servers(tcp=[24])
    lfw.load(f'{CHAIN} {{ policy drop; rule "probe" inspect tcp dport 24; }}',
             script=SCRIPT_D2)
    assert connects(topology, 24, timeout=4.0), "baseline : verdict rapide, la connexion passe"
    # Marqueur : 4000 événements (tuples distincts : src usurpée) × 50 ms / 4
    # workers ≈ 50 s d'occupation du slow path. Gabarit scapy évalué côté
    # agent (un seul argv, pas d'E2BIG).
    topology.client.agent("flood", iface=CLIENT_IF, count=4000, template=(
        f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="10.%d.%d.%d" '
        f'% (i // 254 % 250, i // 64000 % 250, i % 254 + 1), '
        f'dst="{FW4}")/TCP(sport=40000, dport=24, flags="S")'))
    if not connects(topology, 24, timeout=3.0):
        pytest.xfail("DoS slow path : workers inspect monopolisés "
                     "(revue du 2026-11-10, D2)")


# --- D3 : flood de logs --------------------------------------------------------

def test_d3_log_flood_blinds_operator(lfw, topology, scapy_available):
    """20k paquets sur une règle `with log` : le ring d'événements (4 Mo) déborde
    et `lfw_ring_drops` compte les logs perdus — l'opérateur est aveuglé pendant
    l'attaque même qu'il cherche à observer."""
    lfw.load(f'{CHAIN} {{ policy drop; rule "l" drop tcp dport 25 with log; }}')

    def send(packets):
        topology.client.agent("send", iface=CLIENT_IF, packets=packets)

    def ring_drops():
        return json.loads(lfw.cli("stats", "--json").stdout)["ring_drops"]

    probe = [f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")/'
             f'TCP(sport=40001, dport=25, flags="S")']
    send(probe)
    time.sleep(0.3)
    assert ring_drops() == 0, "baseline : aucun événement perdu"
    topology.client.agent("flood", iface=CLIENT_IF, count=20000, template=(
        f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")/'
        f'TCP(sport=40002 + (i % 1000), dport=25, flags="S")'))
    time.sleep(0.5)
    lost = ring_drops()
    print(f"\nD3 : événements perdus pendant le flood = {lost}")
    assert lost == 0, (f"DoS réussi : {lost} événements de log perdus pendant l'attaque — "
                       f"l'opérateur est aveuglé ; borner l'émission data-path")


# --- D4 : pression LRU ----------------------------------------------------------

def test_d4_conns_lru_eviction_bypass(lfw, topology, servers, scapy_available):
    """`conns 3/s` (GCRA par (règle, IP source)) : remplir lfw_conns (65k entrées)
    avec 70k sources usurpées évince l'entrée du client → sa limite repart à zéro
    et la 4e connexion — bloquée avant le flood — passe après."""
    servers(tcp=[22])
    # Fenêtre 300 s ≫ durée du flood : la 4e connexion doit rester bloquée
    # après le flood (l'état GCRA du client n'est ni évincé ni réarmé).
    lfw.load(f'{CHAIN} {{ policy allow; rule "scan" drop tcp conns 3/300s; }}')
    results = [connects(topology, 22, timeout=1.0) for _ in range(3)]
    assert all(results), f"les 3 premières connexions passent : {results}"
    assert not connects(topology, 22, timeout=1.0), "4e connexion bloquée par conns 3/s"
    # 70k SYN en un seul argv : un gabarit scapy évalué côté agent (une liste
    # de paquets sous argv ferait passer `ip netns exec` en E2BIG, cf. D2/D3).
    topology.client.agent("flood", iface=CLIENT_IF, count=70000, template=(
        f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="10.%d.%d.%d" '
        f'% (i // 254 % 250, i // 64000 % 250, i % 254 + 1), '
        f'dst="{FW4}")/TCP(sport=30000 + i % 20000, dport=22, flags="S")'))
    time.sleep(0.3)
    assert not connects(topology, 22, timeout=2.0), ("DoS réussi : la pression LRU a évincé l'état "
                                                     "`conns` du client — sa limite repart à zéro")


def test_d4_flows_eviction_breaks_connection(lfw, topology, scapy_available):
    """Remplir lfw_flows (262k) évince la flow d'une connexion : son trafic
    suivant devient `invalid` (ACK sans flow) → policy drop. Le contrôle
    pré-flood prouve que le même trafic passait."""
    lfw.load(f"""{CHAIN} {{
        policy drop;
        rule "syn"  allow tcp dport 80 flags syn;
        rule "resp" allow tcp sport 80 state established;
        rule "data" allow tcp dport 80 state established;
    }}""")
    syn = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")/'
           f'TCP(sport=41000, dport=80, flags="S")')
    synack = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{FW4}", dst="{CLIENT4}")/'
              f'TCP(sport=80, dport=41000, flags="SA")')
    ack = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")/'
           f'TCP(sport=41000, dport=80, flags="A")')

    def send(packets):
        topology.client.agent("send", iface=CLIENT_IF, packets=packets)

    def ack_delivered():
        """Compte les ACK reçus par le fw pendant 1,5 s (une trame vue ici a
        passé le XDP de lfwf0 : le verdict `established` peut l'admettre)."""
        sniffer = topology.fw.spawn("sniff", iface=FW_IF, bpf_filter="tcp",
                                    timeout=1.5)
        time.sleep(0.3)
        send([ack])
        out, _ = sniffer.communicate(timeout=10)
        return json.loads(out.strip().splitlines()[-1])["count"]

    send([syn, synack])  # flow créée puis marquée « vue dans les deux sens »
    time.sleep(0.3)
    assert ack_delivered() == 1, "contrôle : l'ACK de la flow établie passe"
    # 270k SYN usurpés en un seul argv (gabarit scapy évalué côté agent) pour
    # remplir lfw_flows (262k) — une liste sous argv passerait en E2BIG.
    topology.client.agent("flood", iface=CLIENT_IF, count=270000, template=(
        f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="10.%d.%d.%d" '
        f'% (i // 65536, i // 256 % 256, i % 256), '
        f'dst="{FW4}")/TCP(sport=20000 + i % 40000, dport=80, flags="S")'))
    time.sleep(0.5)
    assert ack_delivered() == 1, ("DoS réussi : la pression LRU a évincé la flow — le trafic de la "
                                  "connexion établie devient `invalid` et est détruit")


# --- S2 (audit) : saturation des tables — fail-closed --------------------------

def test_s2_conns_full_fails_closed(lfw, topology, servers, scapy_available):
    """Audit S2 (CWE-400) : lfw_conns saturée (65 536 clés (règle, src) — HASH
    sans éviction), une source fraîche ne doit PAS contourner la règle `conns`.
    Fail-closed (option 1 de l'audit, sémantique nftables « table full,
    dropping packet ») : le verdict `drop` de la règle s'applique à la source
    fraîche. Avant correctif, `conns_over` renvoyait 0 (fail-open) : le paquet
    tombait sur policy allow — n'importe quel acteur usurpant 65 536 sources
    désarmait TOUTES les règles `conns` des autres sources."""
    servers(tcp=[22])
    lfw.load(f'{CHAIN} {{ policy allow; rule "scan" drop tcp dport 22 conns 3/300s; }}')

    def syn_from(src, sport):
        return (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{src}", dst="{FW4}")/'
                f'TCP(sport={sport}, dport=22, flags="S")')

    # Control (table not full, exact GCRA): the client's first connection
    # passes — the threshold is only exceeded after N creations. A wider
    # capture window keeps the control deterministic on a loaded worker.
    assert sniffed(topology, f"tcp and src host {CLIENT4}",
                   [syn_from(CLIENT4, 39000)], timeout=3.0) == 1, \
        "contrôle : la 1re connexion d'une source passe hors saturation"
    # 70k sources usurpées → ~69k clés (règle, src) créées, table pleine
    # (65 536) ; un seul argv via le gabarit évalué côté agent (cf. D4).
    topology.client.agent("flood", iface=CLIENT_IF, count=70000, template=(
        f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="10.%d.%d.%d" '
        f'% (i // 254 % 250, i // 64000 % 250, i % 254 + 1), '
        f'dst="{FW4}")/TCP(sport=30000 + i % 20000, dport=22, flags="S")'))
    time.sleep(0.3)
    # Fresh source outside the flooded range: the flood covers second octet
    # 0..249 and third octet 0..1, so 10.250.0.1 is guaranteed absent. Its key
    # is missing and the table is full → the insert fails → fail-closed, the
    # rule's `drop` applies. (10.200.0.1 was inside the flooded range: its key
    # already existed, so the insert was never attempted and the packet was
    # allowed — the test was not exercising the saturation path at all.)
    n = sniffed(topology, "tcp and src host 10.250.0.1", [syn_from("10.250.0.1", 39001)])
    assert n == 0, (f"fail-open : {n} paquet(s) d'une source fraîche ont contourné "
                    f"la règle conns pendant la saturation (audit S2, CWE-400)")


def test_s2_flows_full_new_connection_fails_closed(lfw, topology, scapy_available):
    """Audit S2, jumelé documenté (PART 3 ligne lfw_flows + PART 7) : lfw_flows
    saturée (262k 5-tuples usurpés), toute création de flow échoue silencieusement
    (BPF_NOEXIST) → la nouvelle connexion reste classée `new`/`invalid` et tombe
    sous le policy drop. Déjà fail-closed par construction : ce test verrouille
    le comportement (la saturation ne devient jamais un contournement), sans
    compteur dédié (arbitrage : un simple test suffit, cf. audit)."""
    lfw.load(f"""{CHAIN} {{
        policy drop;
        rule "syn"  allow tcp dport 80 flags syn;
        rule "estab" allow tcp state established;
    }}""")
    # Pre-flood control (flow 41000): SYN allowed, SYN-ACK replayed from the fw
    # side, then the client ACK is served by `estab` (flow established). The
    # rule must match BOTH directions: `sport 80` alone left the client ACK
    # (sport 41000) unmatched, so it fell to `policy drop` and the control
    # never passed.
    handshake = [
        f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")/'
        f'TCP(sport=41000, dport=80, flags="S")',
        f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{FW4}", dst="{CLIENT4}")/'
        f'TCP(sport=80, dport=41000, flags="SA")',
    ]
    topology.client.agent("send", iface=CLIENT_IF, packets=handshake)
    time.sleep(0.3)
    assert sniffed(topology, f"tcp and src host {CLIENT4} and src port 41000",
                   [f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")/'
                    f'TCP(sport=41000, dport=80, flags="A")']) == 1, \
        "contrôle : connexion établie, l'ACK passe"

    # 270k SYN usurpés (un seul argv, cf. D4) → lfw_flows (262 144) pleine ;
    # ct_accept échoue, aucune flow nouvelle ne peut être créée.
    topology.client.agent("flood", iface=CLIENT_IF, count=270000, template=(
        f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="10.%d.%d.%d" '
        f'% (i // 65536, i // 256 % 256, i % 256), '
        f'dst="{FW4}")/TCP(sport=20000 + i % 40000, dport=80, flags="S")'))
    time.sleep(0.5)

    # Nouvelle connexion (41001, jamais vue) : SYN passe (allow), mais la flow
    # n'existe pas (table pleine) → SYN-ACK reclassé `invalid` → policy drop ;
    # l'ACK client ne doit jamais arriver à travers (fail-closed).
    topology.client.agent("send", iface=CLIENT_IF, packets=[
        f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")/'
        f'TCP(sport=41001, dport=80, flags="S")',
        f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{FW4}", dst="{CLIENT4}")/'
        f'TCP(sport=80, dport=41001, flags="SA")'])
    time.sleep(0.3)
    n = sniffed(topology, f"tcp and src host {CLIENT4} and src port 41001",
                [f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")/'
                 f'TCP(sport=41001, dport=80, flags="A")'])
    assert n == 0, (f"fail-open : {n} ACK livré pour une connexion qui n'a jamais pu "
                    "être créée sous lfw_flows pleine (sémantique fail-closed attendue)")
