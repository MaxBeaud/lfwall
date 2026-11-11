"""S1 — portée du cache de verdicts inspect par site d'attachement (3.6).

La clé de `lfw_verdicts` porte (5-tuple, ifindex, hook) depuis l'ABI v8 :
un verdict appris depuis un attachement (ifindex, hook) ne sert jamais la
même 5-tuple arrivant ingress sur un autre site d'attachement — elle doit
être rejugée localement (remontée, puis verdict du site). Avant v8, la clé
ignorait ifindex/hook : un hit hors site autorisait la 5-tuple réinjectée
sur une interface dont la policy est `drop` (audit §S1, CWE-282/863).

Topologie (conftest) : le démon tourne dans le netns fw ; lfwfw0 fait face
au netns client (lfwfw0 ↔ lfwc0), lfwfw1 au netns srv (lfwfw1 ↔ lfws0).
Une trame envoyée depuis le netns srv (send sur lfws0) arrive ingress sur
lfwfw1. Pas de listener sur :22 dans le netns fw : un SYN servi obtient une
réponse RST (une seule, jamais retransmise) — observable nette et sans
flottement de compteur.
"""

import json
import textwrap
import time

from conftest import CLIENT4, CLIENT_IF, FW4, FW_IF, FWS_IF, SRV_IF

SPORT = 40000  # port source fixé : la réinjection réutilise la 5-tuple exacte

SYN = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")'
       f'/TCP(sport={SPORT}, dport=22, flags="S", seq=1)')

PROBE = 'rule "probe" inspect tcp dport 22 with limit 100/s'

# Chaînes du test, une par site d'attachement (ici ingress), politiques
# différentes :
# - site client (lfwfw0, face client) : règle inspect servie par le slow
#   path (on-miss allow) — le verdict « allow »/« drop » y est appris (TTL
#   défaut 30 s, bien au-delà de la durée du test) ;
# - site srv : le juge inspect homonyme, avec sa propre policy.
CHAIN_CLIENT = f'ingress on "{FW_IF}"'
CHAIN_SRV = f'ingress on "{FWS_IF}"'

SCRIPT_ALLOW = textwrap.dedent("""\
    --!strict
    function probe(pkt)
        return false  -- slow path : verdict « allow » mis en cache
    end
""")

SCRIPT_DROP = textwrap.dedent("""\
    --!strict
    function probe(pkt)
        return true  -- slow path : verdict « drop » mis en cache
    end
""")


def _send_syn(netns, iface):
    """Injecte le SYN depuis le netns `netns` sur son interface `iface`."""
    r = netns.agent("send", iface=iface, packets=[SYN])
    assert r["sent"] == 1, "injection scapy perdue"


def _probe_packets(lfw):
    """Somme des paquets des compteurs de la règle « probe » (les 2 chaînes)."""
    out = lfw.cli("stats", "--json").stdout
    counters = json.loads(out)["counters"]
    return sum(c["packets"] for c in counters
               if (c["label"] or "").endswith("« probe »"))


def _syn_acks_seen_during(topology, action):
    """Exécute `action` pendant une fenêtre de capture des SYN-ACK noyau
    (filtre SYN+ACK, hors RST) vus côté client ; renvoie le compte."""
    sniffer = topology.client.spawn("sniff", iface=CLIENT_IF,
                                    bpf_filter="tcp[tcpflags] & (tcp-syn|tcp-ack)"
                                               f" == (tcp-syn|tcp-ack) and dst host {CLIENT4}",
                                    timeout=2.0)
    action()
    out, _ = sniffer.communicate(timeout=10)
    return json.loads(out.strip().splitlines()[-1])["count"]


def _rsts_seen_during(topology, action):
    """Comme `_syn_acks_seen_during`, mais ne compte que les RST noyau."""
    sniffer = topology.client.spawn("sniff", iface=CLIENT_IF,
                                    bpf_filter="tcp[tcpflags] & tcp-rst != 0"
                                               f" and dst host {CLIENT4}",
                                    timeout=2.0)
    action()
    out, _ = sniffer.communicate(timeout=10)
    return json.loads(out.strip().splitlines()[-1])["count"]


# --- Sens direct : allow appris via A (client), B strict (srv) ---------------

def test_allow_learned_via_client_site_is_not_served_on_srv_site(lfw, topology):
    """Le verdict allow appris via lfwfw0 ne sert pas la même 5-tuple
    arrivant ingress sur lfwfw1 (policy drop locale, on-miss drop par
    défaut) : elle remonte à nouveau (2 remontées, une par site) et le
    strict-site n'émet aucun SYN-ACK (le hit hors site de v7 en émettait)."""
    lfw.load(f"""
        {CHAIN_CLIENT} {{
            policy drop; {PROBE}, on-miss allow;
        }}
        {CHAIN_SRV} {{
            policy drop; {PROBE};
        }}
    """, script=SCRIPT_ALLOW)

    # 1) Apprentissage via le site client : remontée, verdict allow caché.
    _send_syn(topology.client, CLIENT_IF)
    time.sleep(0.5)  # remontée + verdict du worker, marge large

    # 2) Réinjection : la même 5-tuple, ingress sur l'AUTRE attachement
    #    (policy strict de lfwfw1). La fenêtre ne compte que les SYN-ACK :
    #    post-fix, la réinjection est posée en on-miss drop par la chaîne
    #    srv — jamais servie par le verdict hors site (le RST du noyau, s'il
    #    existe, est exclu par le filtre SYN+ACK).
    syn_acks = _syn_acks_seen_during(topology, lambda: _send_syn(topology.srv, SRV_IF))
    assert syn_acks == 0, f"hit hors site : {syn_acks} SYN-ACK(s) noyau"
    time.sleep(0.5)  # marge de remontée de lfwfw1 avant le relevé des compteurs
    assert _probe_packets(lfw) == 2, "portée v8 : une remontée par site"


# --- Sens inverse : drop de record appris via A ne suit pas vers B -----------

def test_drop_of_record_learned_via_client_site_kept_on_srv_site(lfw, topology):
    """Un verdict drop appris via lfwfw0 ne suit pas la 5-tuple vers lfwfw1
    (policy allow, même règle inspect homonyme) : le SYN réinjecté est jugé
    par le site srv (on-miss allow) et reçoit sa réponse noyau ; avant v8,
    l'abattage appris sur lfwfw0 suivait la trame (aucune réponse)."""
    lfw.load(f"""
        {CHAIN_CLIENT} {{
            policy drop; {PROBE}, on-miss allow;
        }}
        {CHAIN_SRV} {{
            policy allow; {PROBE}, on-miss allow;
        }}
    """, script=SCRIPT_DROP)

    # 1) drop de record appris via le site client.
    _send_syn(topology.client, CLIENT_IF)
    time.sleep(0.5)

    # 2) La même 5-tuple depuis le site srv : miss de clé (…, lfwfw1) →
    #    jugée localement (on-miss allow) → le noyau répond RST (pas de
    #    listener) — un RST par SYN servis, jamais retransmis. Avant v8,
    #    l'abattage appris via lfwfw0 suivait la trame : aucune réponse.
    rsts = _rsts_seen_during(
        topology, lambda: _send_syn(topology.srv, SRV_IF))
    assert rsts >= 1, f"drop hors site suivi : {rsts} RST noyau"
    time.sleep(0.5)
    assert _probe_packets(lfw) == 2, "portée v8 : une remontée par site"
