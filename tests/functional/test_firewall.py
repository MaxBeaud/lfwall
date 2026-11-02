"""Comportement de bout en bout : DSL → maps → XDP → paquets réels (3.6, 3.7, 7)."""

import json
import subprocess

import pytest

from conftest import CLIENT4, CLIENT4_ALT, CLIENT_IF, FW4, FW6, FW_IF, wait_until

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
    r = topology.client.agent("ping", host=FW4, count=40, interval=0.01)
    # Au-delà du budget la règle est non matchante → policy drop (3.6).
    assert 1 <= r["received"] < 40, r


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


def test_rollback_beyond_previous_generation_redeploys(lfw, topology, servers):
    """Révision absente des deux slots : l'IR stocké est recompilé (5.1)."""
    servers(tcp=[22, 23, 24])
    for port in (22, 23, 24):
        lfw.load(f'{CHAIN} {{ policy drop; rule allow tcp dport {port}; }}', name=f"p{port}")
    out = lfw.cli("rollback", "1").stdout
    assert "bascule" not in out and "redéployée" in out, out
    assert connects(topology, 22) and not connects(topology, 24)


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


# --- inspect (3.6) : sans démon slow-path, seul `on-miss` s'applique ---------------

SCRIPT = """\
    --!strict
    function probe(pkt)
        return false
    end
"""


@pytest.mark.parametrize("on_miss,expected", [("drop", False), ("allow", True)])
def test_inspect_on_miss(lfw, topology, servers, on_miss, expected):
    servers(tcp=[22])
    lfw.load(f"""
        {CHAIN} {{
            policy drop;
            rule "probe" inspect tcp dport 22 with limit 100/s, on-miss {on_miss};
        }}
    """, script=SCRIPT)
    assert connects(topology, 22) is expected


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


def sniffed(topology, bpf_filter, packets):
    """Envoie `packets` depuis le client ; renvoie le nombre vu côté fw (après XDP)."""
    sniffer = topology.fw.spawn("sniff", iface=FW_IF, bpf_filter=bpf_filter, timeout=1.5)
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


def test_tcp_flags_reach_fw(lfw, topology, scapy_available):
    """Un SYN forgé vers un port autorisé passe ; vers un port filtré, non."""
    lfw.load(f'{CHAIN} {{ policy drop; rule allow tcp dport 22; }}')
    syn = lambda port: f'{eth(FW4)}/TCP(sport=40000, dport={port}, flags="S")'
    assert sniffed(topology, f"tcp and dst host {FW4}", [syn(22)]) == 1
    assert sniffed(topology, f"tcp and dst host {FW4}", [syn(23)]) == 0


# --- Non implémenté dans le noyau : documenté par xfail --------------------------------


@pytest.mark.xfail(reason="table de flows (6.2, D1-a) pas encore implémentée : `state` ne matche jamais", strict=True)
def test_state_established(lfw, topology, servers):
    servers(tcp=[22])
    lfw.load(f'{CHAIN} {{ policy drop; rule "estab" allow tcp state new | established; }}')
    assert connects(topology, 22)


@pytest.mark.xfail(reason="table de flows (6.2, D1-a) pas encore implémentée : `conns` en dépend", strict=True)
def test_conns_scan_detection(lfw, topology, servers):
    servers(tcp=[22])
    lfw.load(f'{CHAIN} {{ policy allow; rule "scan" drop tcp conns 3/s; }}')
    results = [connects(topology, 22, timeout=0.3) for _ in range(10)]
    assert not all(results), "au-delà de 3 connexions/s, la règle doit dropper"
