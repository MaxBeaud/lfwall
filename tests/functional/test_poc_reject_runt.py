"""Preuve de concept : borne manquante dans reject_v4/reject_v6.

La forge RST ne garantit que 8 octets de L4 original (oe + 14 + 20 + 8),
puis lit ot->ack_seq (ol4+8..12) et le mot de drapeaux (ol4+12..14). Or
les bornes vérifiées ne couvrent que jusqu'à ol4+8 : une trame runt
(42 o en IPv4, 62 o en IPv6 — 14 + 20/40 + 8) passe toutes les bornes et
les lectures à ol4+8..14 tombent au-delà de data_end.

Deux manifestations selon le vérificateur du noyau :

  1. noyau stock : « invalid access to packet » au chargement de l'objet
     BPF → aucun déploiement ne fonctionne ; les tests ci-dessous sont
     skippés avec le message du vérificateur.
  2. vérificateur tolérant : la trame runt reçoit un RST forgé dont les
     champs (seq/ack/drapeaux) proviennent d'octets lus hors bornes —
     fuite mémoire noyau.visible sur le réseau.

Correctif attendu : garantir `ol4 + 14` (au lieu de ol4+8) dans
reject_v4/reject_v6 ; une trame trop courte pour citer 14 octets de L4
doit alors être droppée (fail-closed), jamais résorbée par un RST.

Scénarios :
  - contrôle      : SYN normal (54 o) → RST légitime, ack = seq+1, en bornes ;
  - contrôle nég. : runt UDP 42 o → la forge (ICMP, 8 octets cités, en
    bornes) ne produit jamais de RST ;
  - runt v4 (42 o) : tout RST reçu prouve la lecture hors bornes (rouge) ;
  - runt v6 (62 o) : idem.
"""
import json
import time

import pytest

from conftest import CLIENT_IF, FW_IF, CLIENT4, FW4, CLIENT6, FW6

CHAIN = f'ingress on "{FW_IF}"'

CONFIG = f"""\
{CHAIN} {{
    policy drop;
    rule "telnet" reject tcp dport 23;
}}
"""

SEQ_CTRL = 0x11223344          # contrôle : SYN normal, tout en bornes
SEQ_RUNT4 = 0x41424344         # marqueur : seq du runt v4
SEQ_RUNT6 = 0x51525354         # marqueur du runt v6


def _syn_v4():
    """SYN standard (54 o de L3+L4) : la forge lit tout en bornes."""
    return (f'Ether()/IP(src="{CLIENT4}", dst="{FW4}")/'
            f'TCP(sport=40012, dport=23, seq={SEQ_CTRL}, flags="S")')


def _runt_v4():
    """Runt v4 réellement tronqué : 42 o au total (14 Ether + 20 IP + 8 TCP).
    Les octets L4 8..14 attendus par reject_v4 n'existent pas dans la trame :
    toute valeur forgée provient d'après data_end — le pare-feu doit la
    dropper (fail-closed), jamais résorber par un RST."""
    return (f'raw(Ether()/IP(src="{CLIENT4}", dst="{FW4}")/'
            f'TCP(sport=40010, dport=23, seq={SEQ_RUNT4}, flags="S"))[:42]')


def _runt_v6():
    """Runt v6 réellement tronqué : 62 o (14 Ether + 40 IPv6 + 8 TCP)."""
    return (f'raw(Ether()/IPv6(src="{CLIENT6}", dst="{FW6}")/'
            f'TCP(sport=40011, dport=23, seq={SEQ_RUNT6}, flags="S"))[:62]')


def _udp_runt():
    """Contrôle négatif : runt UDP 42 o. Le chemin reject_UDP forge un ICMP
    qui ne cite que 8 octets (en bornes) — jamais de RST attendu."""
    return f'Ether()/IP(src="{CLIENT4}", dst="{FW4}")/UDP(sport=40014, dport=53)'


def _ones_complement_sum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def _verify_v4_tcp_checksums(frame: bytes) -> bool:
    """Verify both IPv4 header checksum and TCP checksum on a forged RST frame."""
    if len(frame) < 54 or int.from_bytes(frame[12:14], "big") != 0x0800:
        return False
    ihl = (frame[14] & 0x0F) * 4
    tot_len = int.from_bytes(frame[16:18], "big")
    ip_hdr = frame[14:14 + ihl]
    if _ones_complement_sum(ip_hdr) != 0:
        return False
    tcp_seg = frame[14 + ihl:14 + tot_len]
    pseudo = frame[14 + 12:14 + 20] + bytes([0, 6]) + len(tcp_seg).to_bytes(2, "big")
    return _ones_complement_sum(pseudo + tcp_seg) == 0


def _parse_rsts(frames, src_host):
    """Extract forged RSTs (src = firewall) from hex-dumped frames.
    Returns (n, seqs, acks, flags, valid_csums)."""
    seqs, acks, flgs, csums = [], [], [], []

    def off_l4(f):
        et = int.from_bytes(f[12:14], "big")
        if et == 0x8100 or et == 0x88A8:
            et = int.from_bytes(f[16:18], "big")
            return 18 + ((f[14] & 0x0F) * 4 if et == 0x0800 else 40)
        if et == 0x0800:
            return 14 + (f[14] & 0x0F) * 4
        if et == 0x86DD:
            return 14 + 40
        return None

    for h in frames:
        f = bytes.fromhex(h)
        if len(f) < 54:
            continue
        o = off_l4(f)
        if o is None or o + 20 > len(f):
            continue
        ip_src = (".".join(str(b) for b in f[14 + 12:14 + 16])
                  if int.from_bytes(f[12:14], "big") == 0x0800 else None)
        if src_host and ip_src is not None and ip_src != src_host:
            continue
        if f[o + 13] & 0x04:  # RST
            seqs.append(int.from_bytes(f[o + 4:o + 8], "big"))
            acks.append(int.from_bytes(f[o + 8:o + 12], "big"))
            flgs.append(f[o + 13])
            csums.append(_verify_v4_tcp_checksums(f))
    return len(seqs), seqs, acks, flgs, csums


def _sniff_rsts(topology, packets, src_host, timeout=2.0):
    """Envoie `packets` depuis le client et renvoie (n, seqs, acks, drapeaux)
    des RST capturés — une trame vue par l'agent sniff a passé le XDP de lfw.
    Le dump est borné par `dump` (arg de sniff) ; les RST du pare-feu sont
    filtrés par adresse source côté v4 (le BPF « tcp » ne voit déjà que du TCP)."""
    sniffer = topology.client.spawn("sniff", iface=CLIENT_IF,
                                    bpf_filter="tcp", timeout=timeout, dump=8)
    time.sleep(0.3)
    topology.client.agent("send", iface=CLIENT_IF, packets=packets)
    out, _ = sniffer.communicate(timeout=timeout + 15)
    r = json.loads(out.strip().splitlines()[-1])
    return _parse_rsts(r.get("dump", []), src_host)


@pytest.fixture
def reject_loaded(lfw, scapy_available):
    r = lfw.load(CONFIG, name="reject_runt", check=False)
    if r.returncode != 0 and "invalid access" in (r.stderr or ""):
        pytest.skip("manifestation 1 : le vérificateur noyau rejette l'objet BPF "
                    "au chargement (borne ol4+14 manquante) — corriger "
                    "reject_v4/reject_v6 ; rien à mesurer sur ce noyau")
    assert r.returncode == 0, f"chargement refusé (autre cause) : {r.stderr}{lfw.daemon_log()}"


def test_reject_controle_syn_normal(lfw, topology, reject_loaded):
    """Control: a normal SYN (54 B) receives a valid forged RST with ack = seq+1
    and valid IPv4 + TCP checksums (regression check for __u32 csum_add)."""
    n, seqs, acks, flgs, csums = _sniff_rsts(topology, [_syn_v4()], FW4)
    assert n >= 1, "no RST received for a normal SYN"
    assert SEQ_CTRL + 1 in acks, f"forged ack != seq+1: {acks}"
    assert any(v & 0x14 == 0x14 for v in flgs), f"expected RST|ACK flags: {flgs}"
    assert any(csums), f"forged RST had invalid IPv4/TCP checksum: {csums}"


def test_reject_runt_udp_pas_de_rst(lfw, topology, reject_loaded):
    """Negative control: UDP runt must never produce a TCP RST."""
    n, _, _, _, _ = _sniff_rsts(topology, [_udp_runt()], FW4)
    assert n == 0, f"{n} RST(s) received for UDP runt"


def test_runt_v4_fuite(lfw, topology, reject_loaded):
    """42 B IPv4 TCP runt must be dropped (fail-closed), never forged."""
    n, seqs, acks, flgs, _ = _sniff_rsts(topology, [_runt_v4()], FW4)
    assert n == 0, f"forged {n} RST(s) from 42 B IPv4 runt: seq={seqs} ack={acks} flags={flgs}"


def test_runt_v6_fuite(lfw, topology, reject_loaded):
    """62 B IPv6 TCP runt must be dropped (fail-closed), never forged."""
    n, seqs, acks, flgs, _ = _sniff_rsts(topology, [_runt_v6()], FW6)
    assert n == 0, f"forged {n} RST(s) from 62 B IPv6 runt: seq={seqs} ack={acks}"
