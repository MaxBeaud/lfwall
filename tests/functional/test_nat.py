"""NAT IPv4 (10.2) : SNAT sur la voie XDP-redirect (routeur), dé-NAT des
réponses, et jamais de résurrection du mapping (audit PART 6 item 12).

La traduction VIT sur la voie redirigée : la redirection (3.11) sort par
ndo_xdp_xmit, hors qdisc — le SNAT est donc appliqué dans le XDP (10.2 « bâti
sur le forwarding »), pas seulement dans le hook TC (qui, en xdpgeneric, voit
la redirect — en natif, jamais : cf. OPTIONS BPF du test 1).
"""

import json
import time

import pytest

from conftest import (CLIENT4, CLIENT_IF, FW4, FW_IF, FWS4, FWS_IF, SRV4,
                      SRV_IF)

ROUTED_NET = "10.78.0.0/24"
CLIENTS_NET = "10.77.0.0/24"

RULES = f"""
    route "to-clients" to {CLIENTS_NET} via "{FW_IF}";
    route "to-srv" to {ROUTED_NET} via "{FWS_IF}";
    ingress on "{FW_IF}"  {{ policy drop; rule "out" allow to {ROUTED_NET}; }}
    ingress on "{FWS_IF}" {{ policy drop; rule "back" allow to {CLIENTS_NET}; }}
    egress on "{FWS_IF}"  {{ policy drop; masquerade; }}
"""


def sniff_on(topology, iface, bpf_filter, packets_sender, timeout=3.0):
    """Compte les paquets vus par le sniffer (netns fw ou autre) pendant
    l'envoi : même gabarit que sniffed() de test_firewall, iface libre."""
    sniffer = topology.fw.spawn("sniff", iface=iface, bpf_filter=bpf_filter, timeout=timeout)
    time.sleep(0.3)
    packets_sender()
    out, _ = sniffer.communicate(timeout=10)
    return json.loads(out.strip().splitlines()[-1])["count"]


def send_from(topology, netns, iface, packets):
    return lambda: netns.agent("send", iface=iface, packets=packets)


def test_masquerade_round_trip(lfw, topology, scapy_available):
    """10.2, chemin du routeur : le ping client→serveur part SNATé (source =
    adresse courante de l'interface de sortie, relue au déploiement par
    netlink) et sa réponse est dé-NATée vers le client — le aller-retour
    complet ne réussit QUE si les deux traductions sont appliquées : une
    réponse non dé-NATée arrive à l'adresse du pare-feu (jamais au client)."""
    lfw.load(RULES)
    # Preuve fil : la requête sort SUIVIE SANS traduction ? jamais — la source
    # sur le fil doit être 10.78.0.1 (masquerade), pas 10.77.0.1.
    req = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{SRV4}")/'
           f'ICMP(type=8, id=0x1234, seq=1)')
    n = sniff_on(topology, FWS_IF, f"icmp and src host {FWS4}",
                 send_from(topology, topology.client, CLIENT_IF, [req]))
    assert n == 1, f"SNAT non appliqué sur la voie redirigée : {n} requête(s) SNATée(s)"

    # Aller-retour complet : la réponse (dst = adresse NAT) est dé-NATée par
    # le XDP ingress puis redirigée vers le client — le noyau du netns
    # serveur répond tout seul à l'echo (sa route 10.77/24 via FWS4 est posée
    # par la topology). Vérifié par un ping entier (id attribué par le noyau :
    # la dé-NAT doit retrouver le mapping par le tuple fil).
    assert topology.client.agent("ping", host=SRV4)["received"] > 0, \
        f"aller-retour NAT : aucune réponse du serveur\n{lfw.daemon_log()}"


def test_snat_fixed_address_round_trip(lfw, topology, scapy_available):
    """`snat to <IPv4>` : même aller-retour avec une adresse figée (10.2 :
    masquerade et snat exclusifs — l'un couvre la voie du routeur)."""
    lfw.load(RULES.replace("masquerade;", f'snat to "{FWS4}";'))
    req = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{SRV4}")/'
           f'ICMP(type=8, id=0x1234, seq=1)')
    n = sniff_on(topology, FWS_IF, f"icmp and src host {FWS4}",
                 send_from(topology, topology.client, CLIENT_IF, [req]))
    assert n == 1, "SNAT fixe non appliqué sur la voie redirigée"
    assert topology.client.agent("ping", host=SRV4)["received"] > 0, \
        f"aller-retour NAT fixe : aucune réponse\n{lfw.daemon_log()}"


def test_evicted_mapping_is_never_resurrected(lfw, topology, scapy_available):
    """Audit PART 6 item 12 : le mapping meurt avec la flow. Un mapping
    évacué sous la pression LRU (262k) ne livre plus rien à l'hôte interne :
    la réponse qui arrive sur l'adresse NAT n'est plus dé-NATée (fail-closed
    sous `policy drop`), et la même réponse, AVANT éviction, l'était
    (contrôle — la preuve que le test porte sur le bon fait)."""
    lfw.load(RULES)

    req = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{SRV4}")/'
           f'ICMP(type=8, id=0x2345, seq=1)')
    reply = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{SRV4}", dst="{FWS4}")/'
             f'ICMP(type=0, id=0x2345, seq=1)')

    # 1) mapping créé (la requête passe côté fil = flow sous le tuple fil).
    n_req = sniff_on(topology, FWS_IF, f"icmp and src host {FWS4}",
                     send_from(topology, topology.client, CLIENT_IF, [req]))
    assert n_req == 1, "contrôle : la requête est SNATée (mapping créé)"

    def forged_reply():
        return topology.srv.agent("send", iface=SRV_IF, packets=[reply])

    # 2) contrôle : réponse forgée du serveur dé-NATée vers le client — une
    #    trame vue sur lfwf0 à destination du client = le dé-NAT a suivi.
    n = sniff_on(topology, FW_IF, f"icmp and dst host {CLIENT4}", forged_reply)
    assert n == 1, "contrôle : la réponse est dé-NATée vers le client (mapping vivant)"

    # 3) pression LRU : 270k flows usurpées remplissent lfw_flows (262k) —
    #    le mapping de l'étape 1 est évacué avec la table (un seul argv via le
    #    gabarit évalué côté agent, cf. D4).
    topology.client.agent("flood", iface=CLIENT_IF, count=270000, template=(
        f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="10.%d.%d.%d" '
        f'% (i // 65536, i // 256 % 256, i % 256), '
        f'dst="{FW4}")/TCP(sport=20000 + i % 40000, dport=80, flags="S")'))
    time.sleep(0.5)

    # 4) la même réponse : plus de mapping = plus de livraison — jamais de
    #    résurrection (une trame vue lfwf0 vers le client = le contournement).
    n = sniff_on(topology, FW_IF, f"icmp and dst host {CLIENT4}", forged_reply)
    assert n == 0, (f"résurrection : {n} réponse(s) livrées à l'hôte interne "
                    "après l'évacuation du mapping (audit PART 6 item 12)")
