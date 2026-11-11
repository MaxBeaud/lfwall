"""Matrice d'attaque de l'attaquant distant — PART 4 de l'audit (A1-A11).

Un test par ligne de la table : chaque vecteur est forgé en scapy depuis le
netns client ; ce qui atteint le sniffer de lfwf0 est passé par le tribunal
XDP. Chaque invariant est exécuté DEUX fois (paramétrage drv/skb du mode
d'attachement XDP, asymétrie veth natif/skb — CONTINUE.md « Lessons learned »
n° 3) : soit 22 tests au total.

Ordre des fixtures — POINT CRUCIAL : LFWALL_XDP_MODE est lu par `getenv`
au moment de l'attachement (src/daemon/loader.cpp:708) dans le processus
lfwalld, qui hérite de l'environnement du processus pytest au `popen`. La
fixture lfw_xdp (ci-dessous) dépend explicitement de xdp_mode PUIS démarre
lfw : le mode est donc posé dans l'environnement AVANT le démarrage du
démon, et chaque exécution attache bien le mode demandé. Les défauts
d'ordre des paramètres dans la signature d'un test seraient trop fragiles :
l'ordre de montage d'une fixture indépendante de lfw n'y est pas garanti.

Limitation documentée (A7) : le RST forgé par `reject` part via
bpf_redirect(ifindex d'arrivée) — muet (-ENXIO) sur veth en mode natif quand
le pair n'a pas de programme XDP. Les observations FILAIRES d'une réponse
forgée ne sont donc portées par le test qu'en mode skb ; en mode drv, la
sonde asserte le compteur de règle (la décision reject a bien été prise)
et documente la perte noyau, hors périmètre lfwall. Les autres tests
n'observent que le chemin d'entrée (verdict XDP), identique dans les deux
modes.
"""

import json
import os
import time

import pytest

from conftest import (CLIENT4, CLIENT4_ALT, CLIENT6, FW4, FW6, FW_IF, CLIENT_IF,
                      FWS_IF)
from test_firewall import connects, eth, sniffed

CHAIN = f'ingress on "{FW_IF}"'
CLIENTS_NET = "10.77.0.0/24"   # segment du client (conftest : 10.77.0.0/24 sur lfwc0)


# --- Mode XDP ----------------------------------------------------------------

@pytest.fixture(params=["drv", "skb"])
def xdp_mode(request):
    """Force LFWALL_XDP_MODE pour chaque exécution (drv puis skb).

    L'audit (PART 4, fin) exige les deux passages : les sémantiques
    d'offload/fusion (GRO, tags VLAN, redirection) diffèrent entre XDP natif
    et générique. La variable est posée pour le TEST courant puis restaurée.
    """
    ancien = os.environ.get("LFWALL_XDP_MODE")
    os.environ["LFWALL_XDP_MODE"] = request.param
    yield request.param
    if ancien is None:
        os.environ.pop("LFWALL_XDP_MODE", None)
    else:
        os.environ["LFWALL_XDP_MODE"] = ancien


@pytest.fixture
def lfw_xdp(xdp_mode, lfw):
    """Le pare-feu de test, démarré APRÈS l'application du mode forcé.

    Dépendance explicite (xdp_mode → lfw) : le démon hérite de
    LFWALL_XDP_MODE au popen et le chargeur le relit à chaque attachement ;
    démarrer lfw avant d'avoir posé la variable ferait courir les deux
    passages drv/skb sur le même mode (défaut : skb sur veth).
    """
    assert os.environ.get("LFWALL_XDP_MODE") == xdp_mode, \
        "LFWALL_XDP_MODE doit être posé avant le démarrage du démon"
    return lfw


def daemon_vivant(lfw):
    """Le démon répond toujours au protocole de contrôle après l'attaque."""
    r = lfw.cli("status", "--json")
    assert json.loads(r.stdout)["schema"] == 1


def _compteur(lfw, texte):
    """Premier compteur noyau dont le label contient `texte`, s'il a compté."""
    st = json.loads(lfw.cli("stats", "--json").stdout)
    return next((c for c in st["counters"]
                 if texte in (c.get("label") or "") and c.get("packets", 0) > 0), None)


# ---------------------------------------------------------------------------
# A1 — IPv6 tronqué + chaîne infinie d'en-têtes d'extension.
#
# La trame n'est PAS construite puis coupée dans le test (attaque[:70] couperait
# la CHAÎNE du gabarit scapy, pas les octets de la trame) : la troncature se
# fait dans l'expression scapy elle-même — raw(...)[:54] garde 14 octets
# d'Ethernet + 40 d'IPv6, dont nexthdr=0 (Hop-by-Hop) ; tout ce qui suit
# l'en-tête IPv6 a disparu. NB : ce drop précède l'évaluation des chaînes
# (parse < 0 → XDP_DROP sans compteur) : on asserte l'absence de passage,
# pas un compteur.

def test_a1_ipv6_tronque_chaine_infinie(lfw_xdp, topology, scapy_available):
    lfw_xdp.load(f"""
        {CHAIN} {{
            policy drop;
            rule "ssh" allow tcp dport 22;
        }}
    """)
    base = f'Ether(dst="ff:ff:ff:ff:ff:ff")/IPv6(src="{CLIENT6}", dst="{FW6}")'
    chain = "/".join(["IPv6ExtHdrHopByHop(nh=0)"] * 8)
    attaque = f'raw({base}/{chain}/TCP(sport=40000, dport=22, flags="S"))[:54]'
    assert sniffed(topology, f"ip6 and dst host {FW6}", [attaque]) == 0, \
        "A1 : une trame à chaîne infinie d'extensions (trame réellement tronquée à 54 o) ne doit jamais passer"
    # Témoin : TCP derrière 2 extensions légitimes atteint le L4 réel (le
    # parseur suit jusqu'à LFW_MAX_IPV6_EXT = 6 en-têtes) et matche la règle.
    temoin = (f'{base}/IPv6ExtHdrHopByHop()/IPv6ExtHdrDestOpt()/'
              f'TCP(sport=40000, dport=22, flags="S")')
    assert sniffed(topology, f"ip6 and dst host {FW6}", [temoin]) == 1, \
        "A1 témoin : TCP derrière 2 extensions légitimes doit passer"
    daemon_vivant(lfw_xdp)


# ---------------------------------------------------------------------------
# A2 — fragment non initial IPv6 (frag=8, nh=17) dont le corps serait un
# « tcp dport 53 » une fois réassemblé par le noyau. Le parseur (parse() dans
# lfwall.bpf.c) rend le fragment non initial SANS ports (pas de L4) : la règle
# tcp dport 53 ne peut jamais matcher → policy drop (décision S11 explicite,
# jamais de RST vers un tiers : la règle est `allow`, pas `reject`).

def test_a2_fragment_non_initial_pas_de_match(lfw_xdp, topology, scapy_available):
    lfw_xdp.load(f"""
        {CHAIN} {{
            policy drop;
            rule "regle-dns" allow tcp dport 53;
        }}
    """)
    base = f'Ether(dst="ff:ff:ff:ff:ff:ff")/IPv6(src="{CLIENT6}", dst="{FW6}")'
    # Témoin : un fragment initial (offset 0) TCP dport 53 franchit le parse
    # et matche la règle.
    assert sniffed(topology, f"ip6 and dst host {FW6}",
                   [f'{base}/IPv6ExtHdrFragment(m=1)/TCP(sport=40000, dport=53, flags="S")']) == 1
    # Attaque (sketch de l'audit) : fragment non initial, nh=17 (UDP), dont le
    # corps — une charge UDP dport 53 — serait un flux « dport 53 » une fois
    # réassemblé par le noyau. Le parseur rend ce fragment SANS ports (pas de
    # L4 évalué) : le dport 53 transporté ne doit JAMAIS nourrir une décision
    # lfwall (ni match, ni RST : la règle est `allow`, pas `reject`).
    # scapy 2.8 : le champ s'appelle `offset` (unités de 8 octets, RFC 2460),
    # pas `frag` — AttributeError sinon.
    frag = (f'{base}/IPv6ExtHdrFragment(offset=8, nh=17, m=1)/'
            f'UDP(sport=40000, dport=53)')
    n = sniffed(topology, f"ip6 and dst host {FW6}", [frag])
    assert n == 0, (f"A2/S11 : {n}/1 : le dport 53 d'un fragment non initial "
                    f"ne doit jamais matcher")
    # Le drop passe par la policy : décision explicite et comptée.
    assert _compteur(lfw_xdp, "policy") is not None, \
        "A2/S11 : le fragment non initial doit être droppé par la policy (compteur)"
    daemon_vivant(lfw_xdp)


# ---------------------------------------------------------------------------
# A3 — mensonge de longueur AH (len=255 ⇒ 1028 octets revendiqués) dans une
# trame de ~80 o. Le parseur avance de 1028 o (au-delà de data_end) puis
# réalise que le « L4 » est illisible : ports non lus (borne udp/paire), le
# TCP sermonné ne matche jamais dport 53, et aucune lecture hors bornes
# (le vérificateur valide les bornes au chargement de l'objet).

def test_a3_ah_longueur_mensonge(lfw_xdp, topology, scapy_available):
    lfw_xdp.load(f"""
        {CHAIN} {{
            policy drop;
            rule "regle-dns" allow tcp dport 53;
        }}
    """)
    base = f'Ether(dst="ff:ff:ff:ff:ff:ff")/IPv6(src="{CLIENT6}", dst="{FW6}")'
    # scapy 2.8 : la classe AH habite scapy.layers.ipsec et son champ de
    # longueur est `payloadlen` (unités de 4 octets − 2) — pas IPv6ExtHdrAH/len.
    menteur = f'{base}/AH(nh=6, payloadlen=255)/TCP(sport=40000, dport=53)'
    assert sniffed(topology, f"ip6 and dst host {FW6}", [menteur]) == 0, \
        "A3 : l'AH mensonger (1028 o revendiqués dans une trame de 80 o) ne doit jamais laisser matcher le L4"
    # Témoin : le même enchaînement avec un AH honnête (longueur réelle 12 o)
    # atteint le TCP réel et matche la règle.
    assert sniffed(topology, f"ip6 and dst host {FW6}",
                   [f'{base}/AH(nh=6, payloadlen=1)/TCP(sport=40000, dport=53)']) == 1, \
        "A3 témoin : AH honnête + TCP dport 53 → match"
    daemon_vivant(lfw_xdp)


# ---------------------------------------------------------------------------
# A4 — erreur ICMPv6 citant un inner ext-headeré (analogique CVE-2026-46244).
#
# Sémantique EXACTE (lfwall.bpf.c) : parse_inner lit l'en-tête IPv6 CITÉ et en
# tire proto = nexthdr (SANS parcours d'extensions) puis les ports aux premiers
# octets du L4 supposé. Pour être classée `related`, ct_classify doit retrouver
# une flow EXISTANTE de lfw_flows pour le 5-tuple cité : le témoin du test
# établit donc D'ABORD la connexion (connects vers FW6:22, sport figé), avant
# d'injecter l'erreur. Un inner ext-headeré produit un
# 5-tuple fantôme (proto = 0/43/60, ports = octets d'options) qui ne peut
# jamais matcher une flow TCP établie → INVALID → policy drop. C'est la
# direction fail-closed documentée dans l'audit (S12-S14, parse_inner) :
# l'attaque ne doit JAMAIS donner `related`.
#
# L'erreur est émise depuis la vraie adresse du client (CLIENT6) : aucune
# usurpation en jeu, seule la classification d'état est sous test ; l'anti-
# usurpation n'est pas configurée dans cette chaîne (policy drop + état seul).

def test_a4_icmpv6_citant_inner_extensions(lfw_xdp, topology, servers, scapy_available):
    servers(tcp=[22])
    lfw_xdp.load(f"""
        {CHAIN} {{
            policy drop;
            rule "retour" allow state new | established | related;
        }}
    """)
    # 1) Établir le flux (connecte réellement FW6:22 depuis le client, sport
    #    figé) : sinon l'erreur honnête serait elle-même `invalid` (parse_inner
    #    exige une flow existante pour classer `related`).
    assert connects(topology, 22, host=FW6, sport=50000, timeout=2.0), \
        "A4 : la connexion témoin doit s'établir (state new | established)"
    # 2) Témoin : erreur ICMPv6 citant un inner TCP honnête du flux ci-dessus
    #    (proto 6, ports à leur place) → related → le tribunal la laisse passer.
    err_lisible = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IPv6(src="{CLIENT6}", dst="{FW6}")/'
                   f'ICMPv6DestUnreach()/IPv6(src="{CLIENT6}", dst="{FW6}")/'
                   f'TCP(sport=50000, dport=22, flags="PA")')
    assert sniffed(topology, f"icmp6 and dst host {FW6}", [err_lisible]) == 1, \
        "A4 témoin : l'erreur ICMPv6 citant un inner TCP honnête d'un flux établi est `related`"
    # 3) Attaque : les mêmes adresses et ports, mais un Hop-by-Hop introduit
    #    ENTRE l'en-tête inner et le TCP : le tuple cité devient fantôme →
    #    jamais `related` → drop (fail-closed).
    err_cache = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IPv6(src="{CLIENT6}", dst="{FW6}")/'
                 f'ICMPv6DestUnreach()/IPv6(src="{CLIENT6}", dst="{FW6}")/'
                 f'IPv6ExtHdrHopByHop(nh=6)/TCP(sport=50000, dport=22, flags="PA")')
    n = sniffed(topology, f"icmp6 and dst host {FW6}", [err_cache])
    assert n == 0, (f"A4 : {n}/1 erreur ICMPv6 citant un inner ext-headeré "
                    f"classée related — la décision parse_inner (fail-closed) "
                    f"doit prévaloir")
    daemon_vivant(lfw_xdp)


# ---------------------------------------------------------------------------
# A5 — options TCP désalignées / inattendues (NOP + MSS + option kind 30 à
# charge brute, longueur impaire) : les drapeaux sont lus à l'OCTET 13 de
# l'en-tête TCP (position fixe indépendante de doff) et le parseur ne lit que
# les 14 premiers octets du L4 : les options sont ignorées, sans décaler
# aucune lecture. La sonde montre aussi le slow path : le SYN à options
# exotiques remonte au worker d'inspection Luau — aucune erreur, aucun OOB,
# la policy tient avant ET après.

def test_a5_options_tcp_desalignees(lfw_xdp, topology, servers, scapy_available):
    servers(tcp=[22])
    lfw_xdp.load(f"""
        {CHAIN} {{
            policy drop;
            rule "probe" inspect tcp dport 22 with limit 100/s, on-miss allow;
        }}
    """, script="""\
        --!strict
        function probe(pkt)
            return false
        end
    """)
    # 1) Témoin : SSH admis avant l'attaque (le démon est sain).
    assert connects(topology, 22, timeout=4.0), "témoin : SSH admis avant l'attaque options"
    # 2) Attaque : option inconnue (kind 30) à charge brute impaire — la
    #    lecture des drapeaux (octet 13) ne dépend pas de doff : le SYN suit
    #    sa règle (inspect → on-miss allow) et sort.
    option30 = b"\x01\x02\x80\x01\x02"
    paquets = [f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")/'
               f'TCP(sport=40000, dport=22, flags="S", '
               f"options=[('NOP', None), ('MSS', 1440), (30, {option30!r})])"]
    n = sniffed(topology, f"tcp and dst host {FW4}", paquets)
    assert n == 1, "A5 : le SYN à options exotiques doit suivre sa règle (allow)"
    # 3) Le démon et le slow path tiennent toujours (aucun worker OOB, aucun
    #    SIGSYS seccomp) : la connexion passe encore.
    assert connects(topology, 22, timeout=4.0), \
        "A5 : le démon et la policy inspect tiennent après l'attaque"
    daemon_vivant(lfw_xdp)


# ---------------------------------------------------------------------------
# A6 — recouvrement de fragments v4 (teardrop) : IP(frag=0, mf=1)/TCP puis
# IP(frag=1)/UDP. lfwall ne réassemble JAMAIS (comportement correct) : le
# fragment non initial (offset ≠ 0) est vu sans ports (`fragment` matche) et
# la règle dédiée le droppe explicitement — aucun passage, aucun reassembly
# trompeur.

def test_a6_teardrop_recouvrement_v4(lfw_xdp, topology, scapy_available):
    lfw_xdp.load(f"""
        {CHAIN} {{
            policy drop;
            rule "frags" drop fragment;
            rule "ok"    allow not fragment;
        }}
    """)
    ip = lambda extra: (f'Ether(dst="ff:ff:ff:ff:ff:ff")/'
                        f'IP(src="{CLIENT4}", dst="{FW4}", {extra})')
    premier = f'{ip("flags=\'MF\'")}/TCP(sport=40000, dport=22, seq=0, flags="S")'
    assert sniffed(topology, f"ip and dst host {FW4}", [premier]) == 1, \
        "A6 témoin : le fragment initial (offset 0, MF) est admis par « not fragment »"
    # Second fragment : offset 8 à l'unité de 8 octets (frag=1) — non initial,
    # sans ports → le matcher `fragment` le voit (le noyau ne l'a pas encore
    # réassemblé, et lfwall ne réassemble jamais) → drop explicite.
    second = f'{ip("frag=1")}/UDP(sport=40001, dport=53)'
    n = sniffed(topology, f"ip and dst host {FW4}", [second])
    assert n == 0, "A6 : le fragment de recouvrement (non initial) doit être droppé"
    assert _compteur(lfw_xdp, "frags") is not None, \
        "A6 : le drop du fragment non initial doit passer par la règle « frags »"
    daemon_vivant(lfw_xdp)


# ---------------------------------------------------------------------------
# A7 — QinQ (802.1ad + 802.1Q) + règle `reject` sur le service (sonde S3).
#
# Le chemin reject réécrit la trame EN PLACE sans compte des étiquettes : sur
# une trame taguée, ot (l'en-tête TCP original) est localisé 8 octets trop
# tôt (les deux tags sont pris pour de l'IP) — le RST forgé porte alors des
# seq/ack/ports LUS DANS LES OCTETS DE TAG, du contenu choisi par
# l'attaquant. Détection : tout RST reçu du pare-feu dont les champs ne
# dérivent pas correctement de notre SYN (ack ≠ seq+1, ports incohérents)
# trahit le défaut S3 → xfail documenté. S3 corrigé : drop silencieux (ou
# réponse valide uniquement sur le chemin on-tag) — toute réponse pleinement
# cohérente (ack = seq+1, dport = notre sport) est acceptée comme « chemin
# on-tag corrigé ».
#
# Observation filaire : mode skb seulement (le bpf_redirect du reject est
# muet en veth natif, cf. docstring de module) ; en drv, la sonde se limite au
# compteur de la règle (la décision reject est bien prise).

def _rsts_from_frames(frames):
    """(seq, ack, sport, dport) des RST v4 de trames hexadécimales (l'agent
    renvoie `dump` en hexa ; une trame vue côté client a traversé XDP+noyau)."""
    rst = []
    for h in frames:
        f = bytes.fromhex(h)
        if len(f) < 54 or int.from_bytes(f[12:14], "big") != 0x0800:
            continue
        if int(f[14]) != 0x45:   # IPv4 non tagué, ihl 5 : en-tête du forge
            continue
        o = 34
        if f[o + 13] & 0x04:     # RST
            rst.append((int.from_bytes(f[o + 4:o + 8], "big"),
                        int.from_bytes(f[o + 8:o + 12], "big"),
                        int.from_bytes(f[o + 0:o + 2], "big"),
                        int.from_bytes(f[o + 2:o + 4], "big")))
    return rst


def test_a7_qinq_reject_pas_de_reponse_forgee(lfw_xdp, topology, xdp_mode, scapy_available):
    lfw_xdp.load(f"""
        {CHAIN} {{
            policy drop;
            rule "telnet" reject tcp dport 23;
        }}
    """)
    # Témoin (chemin non taggé) : le reject forge un RST et l'émetteur le
    # reçoit avec des champs correctement dérivés du SYN (ack = seq+1).
    syn = f'{eth(FW4)}/TCP(sport=40000, dport=23, seq=0x11223344, flags="S")'
    if xdp_mode == "skb":
        sniffer = topology.client.spawn(
            "sniff", iface=CLIENT_IF,
            bpf_filter=f"tcp and src host {FW4} and tcp[tcpflags] & 0x04 != 0",
            timeout=2.0, dump=8)
        time.sleep(0.3)
        topology.client.agent("send", iface=CLIENT_IF, packets=[syn])
        out, _ = sniffer.communicate(timeout=12)
        r = json.loads(out.strip().splitlines()[-1])
        assert r["count"] >= 1, \
            "témoin : le chemin reject forge bien un RST (non taggé, observé côté émetteur)"
        rst = _rsts_from_frames(r.get("dump", []))
        assert rst and rst[0][1] == 0x11223345 and rst[0][3] == 40000, \
            f"témoin : RST cohérent avec le SYN (ack=seq+1, dport=40000) : {rst}"
    else:
        print("A7 (drv) : RST forgé muet sur veth natif (pair sans prog XDP, "
              "CONTINUE.md n° 3) — témoin filaire observable en skb seulement")
    # Sonde QinQ (S3 probe) : même service, trame 802.1ad + 802.1Q, seq
    # distinctif. Le RST attendu du défaut S3 reviendrait avec des champs
    # lus dans les octets de tag.
    qinq = ('Ether(dst="ff:ff:ff:ff:ff:ff", type=0x88a8)/Dot1AD(vlan=10)/'
            'Dot1Q(vlan=20)/IP(src="{}", dst="{}")/'
            'TCP(sport=40000, dport=23, seq=0x55667788, flags="S")').format(CLIENT4, FW4)
    sniffer = topology.client.spawn(
        "sniff", iface=CLIENT_IF,
        bpf_filter=f"tcp and src host {FW4} and tcp[tcpflags] & 0x04 != 0",
        timeout=2.5, dump=8)
    time.sleep(0.3)
    topology.client.agent("send", iface=CLIENT_IF, packets=[qinq])
    out, _ = sniffer.communicate(timeout=15)
    r = json.loads(out.strip().splitlines()[-1])
    rst = _rsts_from_frames(r.get("dump", []))
    if rst:
        # Une réponse est sortie — vérification du contenu : défaut S3 si les
        # champs ne dérivent pas du L4 réel (octets de tag / mauvais offsets).
        forge = [t for t in rst
                 if t[1] != 0x55667789 or t[3] != 40000 or t[2] != 23]
        if forge:
            pytest.xfail("S3 non corrigé : réponse forgée depuis des octets lus "
                         f"aux mauvais offsets (contenu choisi par l'attaquant) : {forge} "
                         "(attendu post-S3 : drop, ou réponse valide on-tag seulement)")
        # Réponse pleinement cohérente (ack = seq+1, dport = 40000, sport = 23) :
        # chemin on-tag corrigé — accepté.
        assert all(t[2] == 23 for t in rst), f"A7 : RST on-tag incohérent : {rst}"
    # Sinon : aucune réponse sur le fil = drop silencieux (comportement post-S3
    # attendu) — rien à faire, l'invariant tient.
    # Dans les deux modes, la décision reject a bien été prise (la trame QinQ
    # est analysée à travers les deux étiquettes, jamais passée comme non-IP).
    c = _compteur(lfw_xdp, "telnet")
    assert c is not None and c["packets"] >= (2 if xdp_mode == "skb" else 1), \
        f"A7 : le compteur de la règle reject doit compter les SYNs (tagué et non tagué) : {c}"
    daemon_vivant(lfw_xdp)


# ---------------------------------------------------------------------------
# A8 — mensonge de tot_len v4 (IP options revendiquées au-delà de la trame,
# ihl=15) et jumbogram v6 (payload_len 65535 dans une trame minuscule) :
# toute règle `len` matchant sur un mensonge est le défaut S13 (CWE-190) —
# xfail documenté tant qu'il est ouvert. L'invariant de sûreté (aucune
# lecture hors bornes — le vérificateur valide les bornes ; le démon tient)
# est lui vérifié dans tous les cas.
#
# Réseau des témoins calé sous le MTU du lien (1500) : le témoin honnête fait
# 1474 o sur le fil (tot_len 1460) pour matcher réellement la règle.

def test_a8_mensonge_tot_len(lfw_xdp, topology, scapy_available):
    lfw_xdp.load(f"""
        {CHAIN} {{
            policy drop;
            rule "menteur" allow len 1300..1500;
        }}
    """)
    # 1) Témoin honnête : une vraie trame de 1474 o matche la règle len.
    vrai = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")/'
            f'TCP(sport=40000, dport=9, flags="S")/Raw(b"z" * 1420)')
    assert sniffed(topology, f"ip and dst host {FW4}", [vrai]) == 1, \
        "A8 témoin : la règle len matche une trame honnête dans la borne"
    # 2) v4 mensonge : tot_len=1500 revendiqué, ihl=15 (options inexistantes),
    #    trame réelle de ~74 o — la règle len ne doit jamais matcher.
    v4 = ('Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{}", dst="{}", '
          'len=1500, ihl=15)/TCP(sport=40000, dport=9, flags="S")').format(CLIENT4, FW4)
    n = sniffed(topology, f"ip and dst host {FW4}", [v4])
    if n:
        pytest.xfail("S13 non corrigé : la règle len matche sur tot_len mensonger "
                     "(attendu : la longueur réelle fait foi ; pas de lecture OOB)")
    assert n == 0, "A8/S13 : la règle len ne doit pas matcher le tot_len mensonger"
    # 3) v6 jumbogram : payload_len 65535 dans une trame minuscule — aucun
    #    match de règle len (le wrap __u16 de payload_len+40 rend p->len
    #    incohérent de toute façon) ; aucune lecture OOB.
    v6 = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IPv6(src="{CLIENT6}", dst="{FW6}", '
          f'plen=65535)/TCP(sport=40000, dport=9, flags="S")')
    n = sniffed(topology, f"ip6 and dst host {FW6}", [v6])
    if n:
        pytest.xfail("S13 non corrigé : `len` matche sur payload_len 65535 "
                     "(attendu post-S13 : la longueur réelle fait foi)")
    assert n == 0, "A8/S13 : payload_len mensonger ne doit pas matcher `len`"
    daemon_vivant(lfw_xdp)


# ---------------------------------------------------------------------------
# A9 — sonde de redirection de route périmée : une route lfwall pointe une
# interface éphémère (lfwz0) qui est ensuite supprimée — l'ifindex devient
# périmé dans lfw_routes. Comportement attendu : le verdict dégrade vers le
# routage noyau (forward_marked : FIB en désaccord/échec → XDP_PASS) —
# aucun crash, le démon continue de servir, les flux sains passent.

def test_a9_route_perimee_repli_noyau(lfw_xdp, topology, servers):
    servers(tcp=[22])
    try:
        # Paire veth éphémère, entièrement dans le netns fw — les interfaces
        # de session (lfwf0/lfwf1) ne sont pas touchées.
        topology.fw.exec("ip", "link", "add", "lfwz0", "type", "veth",
                         "peer", "name", "lfwz1")
        topology.fw.exec("ip", "addr", "add", "10.99.0.1/24", "dev", "lfwz0")
        topology.fw.exec("ip", "link", "set", "lfwz0", "up")
        topology.fw.exec("ip", "link", "set", "lfwz1", "up")
    except Exception as e:
        pytest.skip(f"topologie : impossible de créer l'interface éphémère : {e}")
    try:
        lfw_xdp.load(f"""
            route "perimee" to 10.99.0.0/24 via "lfwz0";
            ingress on "{FW_IF}"  {{
                policy drop;
                rule "probe" allow to 10.99.0.0/24;
                rule "ok"    allow to {CLIENTS_NET};
            }}
            ingress on "{FWS_IF}"  {{
                policy drop;
                rule "ok2" allow to {CLIENTS_NET};
            }}
        """)
        # Route côté client : le trafic 10.99.0.0/24 transite vers le pare-feu.
        topology.client.exec("ip", "route", "replace", "10.99.0.0/24", "via", FW4,
                             "dev", CLIENT_IF)
        # 1) Interface vivante : la marque s'applique (redirection XDP vers
        #    lfwz0, cul-de-sac volontaire) — pas de crash.
        topology.client.agent("ping", host="10.99.0.1", count=2, timeout=1)
        daemon_vivant(lfw_xdp)
        # 2) Retrait du next-hop → ifindex périmé dans lfw_routes (la route
        #    lfwall n'est pas retirée des maps).
        topology.fw.exec("ip", "link", "del", "lfwz0")
        # 3) Trafic vers le réseau périmé : forward_marked ne trouve plus de
        #    FIB en accord → XDP_PASS, repli sur le routage noyau — aucun
        #    crash, le démon tient toujours.
        topology.client.agent("ping", host="10.99.0.1", count=2, timeout=1)
        daemon_vivant(lfw_xdp)
        # 4) Les flux sains continuent d'être servis après la dégradation.
        assert connects(topology, 22), "A9 : le démon sert toujours après la dégradation"
    finally:
        # Nettoyage : lfwz0 (et son pair lfwz1, qui disparaît avec lui — les
        # deux del en check=False pour rester idempotent) + route client.
        # La paire vivant dans le netns fw, jamais la topologie de session.
        topology.fw.exec("ip", "link", "del", "lfwz0", check=False)
        topology.fw.exec("ip", "link", "del", "lfwz1", check=False)
        topology.client.exec("ip", "route", "del", "10.99.0.0/24", check=False)


# ---------------------------------------------------------------------------
# A10 — surface GRO/LRO : GRO activé sur la paire veth, rafale de trames de
# données + grande trame vers la chaîne inspect. Le slice remonté aux workers
# est borné à LFW_SLICE_MAX=256 (abi.h) côté noyau — contrôlable seulement
# indirectement depuis l'utilisateur : verdict cohérent (les trames passent),
# pas de fuite d'accounting du ring (ring_drops == 0), démon sain après coup.

def test_a10_gro_grosse_trame_inspect(lfw_xdp, topology, servers, scapy_available):
    servers(tcp=[80])
    lfw_xdp.load(f"""
        {CHAIN} {{
            policy drop;
            rule "http" inspect tcp dport 80 with limit 100/s, on-miss allow;
        }}
    """, script="""\
        --!strict
        function http(pkt)
            return false
        end
    """)
    # GRO sur les deux bouts de la paire veth (best-effort : veth n'a pas de
    # LRO, l'option est tentée puis ignorée silencieusement sur un noyau sans
    # le drapeau ; GRO de réception est le mécanisme pertinent ici).
    for ns, dev in ((topology.client, CLIENT_IF), (topology.fw, FW_IF)):
        ns.exec("ethtool", "-K", dev, "gro", "on", check=False)
        ns.exec("ethtool", "-K", dev, "lro", "on", check=False)
    # Flux réel établi (sport figé) : le tuple sert de base à la rafale de
    # données qui suit ; le verdict inspect (on-miss allow) est déjà en cache
    # pour ce tuple.
    assert connects(topology, 80, host=FW6, sport=40000, timeout=3.0), \
        f"A10 : la connexion inspect-allow doit s'établir\n{lfw_xdp.daemon_log()}"
    # Rafale PSH+ACK (même tuple) + grande trame SYN (tuple séparé) : une
    # fusion GRO côté réception, si elle survient, produit une trame agrégée
    # dont le slice inspecté doit rester borné — le verdict doit rester
    # cohérent pour chaque trame.
    data = [f'Ether(dst="ff:ff:ff:ff:ff:ff")/IPv6(src="{CLIENT6}", dst="{FW6}")/'
            f'TCP(sport=40000, dport=80, flags="PA")/Raw(b"Z" * 1400)'] * 16
    gros_syn = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IPv6(src="{CLIENT6}", dst="{FW6}")/'
                f'TCP(sport=39000, dport=80, flags="S")/Raw(b"Z" * 1200)')
    sniffer = topology.fw.spawn("sniff", iface=FW_IF, bpf_filter=f"ip6 and dst host {FW6}",
                                timeout=2.5)
    time.sleep(0.3)
    topology.client.agent("send", iface=CLIENT_IF, packets=[gros_syn] + data)
    out, _ = sniffer.communicate(timeout=15)
    n = json.loads(out.strip().splitlines()[-1])["count"]
    assert n >= 8, (f"A10 : {n}/17 trames vues après XDP — le verdict inspect "
                    f"doit rester cohérent sous GRO")
    # Pas de fuite d'accounting du ring (l'émisition data-path est bornée).
    st = json.loads(lfw_xdp.cli("stats", "--json").stdout)
    assert st["ring_drops"] == 0, f"A10 : fuite d'accounting du ring : {st}"
    # Verdict cohérent : la chaîne inspect sert encore après la rafale.
    assert connects(topology, 80, host=FW6, timeout=3.0), \
        f"A10 : la chaîne inspect doit rester serviable après la rafale GRO\n{lfw_xdp.daemon_log()}"
    daemon_vivant(lfw_xdp)


# ---------------------------------------------------------------------------
# A11 — SYN flood vs règle `conns` (sonde S2) : 70 000 SYNs aux sources
# usurpées, poussés en un seul argv via agent("flood", template=…) (un
# gabarit scapy évalué par l'agent pour chaque i — cf. test_poc_dos_filters :
# une liste sous argv ferait un E2BIG). Sémantique D4 du PoC : la règle
# 3/300s bloque la 4e connexion du client avant le flood. Le point S2 :
# à la saturation de lfw_conns (65 536 entrées), l'insertion GCRA d'une
# nouvelle source usurpée échoue → la règle devient non matchante → policy
# allow (fail-open aujourd'hui) ; attendu post-S2 : fail-closed (le verdict
# de la règle s'applique quand même, drop soutenu).

def test_a11_syn_flood_vs_conns(lfw_xdp, topology, servers, scapy_available):
    servers(tcp=[22])
    lfw_xdp.load(f"""
        {CHAIN} {{
            policy allow;
            rule "scan" drop tcp conns 3/300s;
        }}
    """)
    # Témoin pré-flood (sémantique D4 du PoC) : 3 connexions passent, la 4e
    # est bloquée — la fenêtre 300 s est bien plus longue que le test.
    resultats = [connects(topology, 22, timeout=1.0) for _ in range(3)]
    assert all(resultats), f"témoin pré-flood : {resultats}"
    assert not connects(topology, 22, timeout=1.0), "4e connexion bloquée (conns 3/300s)"
    # 70k SYNs usurpés : le gabarit est évalué côté agent avec `i` injecté ;
    # « src="10.%d.%d.%d" % (…) » forme l'adresse usurpée à partir de i (pas
    # de builtins nécessaires : % est un opérateur) — ~125 000 adresses
    # distinctes pour remplir lfw_conns (65 536).
    template = (
        f'Ether(dst="ff:ff:ff:ff:ff:ff")/'
        f'IP(src="10.%d.%d.%d" % (i // 65536 % 128, i // 256 % 250, i % 250 + 1), '
        f'dst="{FW4}")/'
        'TCP(sport=30000 + i % 20000, dport=22, flags="S")'
    )
    topology.client.agent("flood", iface=CLIENT_IF, count=70000, template=template)
    time.sleep(0.5)
    # Une source fraîche (CLIENT4_ALT, jamais vue avant le flood) : aujourd'hui
    # son GCRA `conns` ne peut pas s'insérer (LRU pleine) → règle non
    # matchante → policy allow → la connexion PASSE. C'est le fail-open S2.
    if connects(topology, 22, source=CLIENT4_ALT, timeout=2.0):
        pytest.xfail("S2 non corrigé : conns en fail-open à la saturation de "
                     "lfw_conns (post-S2 attendu : fail-closed, drop soutenu)")
    assert not connects(topology, 22, source=CLIENT4_ALT, timeout=2.0), \
        "S2 : fail-closed attendu à la saturation (drop soutenu, zéro fail-open)"
    daemon_vivant(lfw_xdp)
