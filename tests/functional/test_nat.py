"""IPv4 NAT functional tests (SPEC 10.2):
  - Masquerade & fixed SNAT on the routed forwarding path (ICMP + UDP +
    stateful TCP). Since M2, a forwarded packet whose egress chain on the
    out-interface has entries/policy/LOG is handed to the kernel stack
    (XDP_PASS → ip_forward) and SNAT is applied by TC egress on the
    out-interface; only de-NAT'd replies (no egress chain on the client
    interface) keep XDP-redirecting.
  - De-NAT of replies back to the internal client,
  - Non-resurrection invariant (audit PART 6 item 12): once a flow leaves
    `lfw_flows`, replies to the NAT IP are never de-NAT'd or delivered internally.
"""

import ctypes
import json
import os
import platform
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
    egress on "{FWS_IF}"  {{ policy drop; masquerade; rule "out" allow to {ROUTED_NET}; }}
"""

STATEFUL_RULES = f"""
    route "to-clients" to {CLIENTS_NET} via "{FW_IF}";
    route "to-srv" to {ROUTED_NET} via "{FWS_IF}";
    ingress on "{FW_IF}" {{
        policy drop;
        rule "est" allow state established;
        rule "web" allow tcp to {ROUTED_NET} dport 18080 state new;
        rule "udp" allow udp to {ROUTED_NET} dport 18081 state new;
    }}
    ingress on "{FWS_IF}" {{
        policy drop;
        rule "est" allow state established;
    }}
    egress on "{FWS_IF}" {{
        policy drop;
        masquerade;
        rule "out" allow to {ROUTED_NET};
    }}
"""


def sniff_on(netns, iface, bpf_filter, packets_sender, timeout=1.5):
    """Sniff on the receiving peer netns: XDP_REDIRECT transmits via
    ndo_start_xmit directly, bypassing AF_PACKET (dev_queue_xmit_nit) on the
    firewall's TX interface, whereas the peer's RX path observes every wire
    frame in both generic and native XDP modes."""
    sniffer = netns.spawn("sniff", iface=iface, bpf_filter=bpf_filter, timeout=timeout)
    time.sleep(0.3)
    packets_sender()
    out, _ = sniffer.communicate(timeout=10)
    return json.loads(out.strip().splitlines()[-1])["count"]


def send_from(topology, netns, iface, packets):
    return lambda: netns.agent("send", iface=iface, packets=packets)


def _clear_pinned_bpf_hash(pin_path: str, key_size: int = 40) -> int:
    """Delete all entries from a pinned BPF hash map via direct bpf(2) syscalls
    (zero external dependencies such as bpftool)."""
    nr_bpf = {"x86_64": 321, "aarch64": 280}.get(platform.machine())
    if nr_bpf is None:
        pytest.skip(f"unsupported architecture for direct bpf(2) syscall: {platform.machine()}")
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    BPF_MAP_DELETE_ELEM = 3
    BPF_MAP_GET_NEXT_KEY = 4
    BPF_OBJ_GET = 7

    path_buf = ctypes.create_string_buffer(pin_path.encode())
    attr = (ctypes.c_uint64 * 16)()
    attr[0] = ctypes.addressof(path_buf)
    map_fd = libc.syscall(nr_bpf, BPF_OBJ_GET, ctypes.byref(attr), 128)
    if map_fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"BPF_OBJ_GET({pin_path}): {os.strerror(err)}")

    deleted = 0
    try:
        key_buf = ctypes.create_string_buffer(key_size)
        next_buf = ctypes.create_string_buffer(key_size)
        keys = []
        first = True
        while True:
            a = (ctypes.c_uint64 * 16)()
            a[0] = map_fd
            a[1] = 0 if first else ctypes.addressof(key_buf)
            a[2] = ctypes.addressof(next_buf)
            rc = libc.syscall(nr_bpf, BPF_MAP_GET_NEXT_KEY, ctypes.byref(a), 128)
            if rc != 0:
                break
            keys.append(next_buf.raw)
            ctypes.memmove(key_buf, next_buf, key_size)
            first = False
        for k in keys:
            kb = ctypes.create_string_buffer(k, key_size)
            a = (ctypes.c_uint64 * 16)()
            a[0] = map_fd
            a[1] = ctypes.addressof(kb)
            if libc.syscall(nr_bpf, BPF_MAP_DELETE_ELEM, ctypes.byref(a), 128) == 0:
                deleted += 1
    finally:
        os.close(map_fd)
    return deleted


def test_masquerade_round_trip(lfw, topology, scapy_available):
    """Masquerade on the routed forwarding path: ICMP echo request leaves with
    src=FWS4 and valid checksum (SNAT applied by TC egress on lfwf1, the M2
    fallback handing the packet to the kernel); reply is de-NAT'd back to
    CLIENT4 via XDP redirect."""
    lfw.load(RULES)
    # dst = MAC du pare-feu : la chaîne egress de lfwf1 a des entrées, donc le
    # repli M2 rend la requête à la pile noyau (XDP_PASS → ip_forward), qui ne
    # transfère que les trames reçues PACKET_HOST (dst unicast).
    req = (f'Ether(dst="{topology.macs[FW_IF]}")/IP(src="{CLIENT4}", dst="{SRV4}")/'
           f'ICMP(type=8, id=0x1234, seq=1)')
    n = sniff_on(topology.srv, SRV_IF, f"icmp and icmp[icmptype] == 8 and src host {FWS4}",
                 send_from(topology, topology.client, CLIENT_IF, [req]))
    assert n == 1, f"SNAT not applied on the forwarded (TC egress) path: saw {n} packet(s)"

    assert topology.client.agent("ping", host=SRV4)["received"] > 0, \
        f"masquerade ping round-trip failed\n{lfw.daemon_log()}"

    stats = json.loads(lfw.cli("stats", "--json").stdout)
    # M2 : la requête n'est PAS redirigée en XDP (la chaîne egress de lfwf1 a
    # des entrées → XDP_PASS, sortie par TC egress) ; seule la réponse de-NAT —
    # aucune chaîne egress sur lfwf0 — reste redirigée en XDP.
    redirs = {r["route"]: r["packets"] for r in stats["redirects"]}
    assert redirs.get("to-clients", 0) >= 1, \
        f"expected de-NAT'd replies to XDP-redirect via {FW_IF}, got {stats['redirects']}"
    egress = [c for c in stats["counters"]
              if c["label"] and c["label"].startswith("egress@") and "« out »" in c["label"]]
    assert any(c["packets"] >= 1 for c in egress), \
        f"expected the forwarded request to hit the egress chain on {FWS_IF}, got {stats['counters']}"


def test_snat_fixed_address_round_trip(lfw, topology, scapy_available):
    """Fixed `snat to <IPv4>;` (unquoted IP literal per grammar): same wire
    translation and ICMP round-trip."""
    lfw.load(RULES.replace("masquerade;", f"snat to {FWS4};"))
    # dst unicast (MAC du pare-feu) : la requête transite par la pile noyau
    # (repli M2) et ressort par TC egress, où le SNAT fixe s'applique.
    req = (f'Ether(dst="{topology.macs[FW_IF]}")/IP(src="{CLIENT4}", dst="{SRV4}")/'
           f'ICMP(type=8, id=0x1234, seq=1)')
    n = sniff_on(topology.srv, SRV_IF, f"icmp and icmp[icmptype] == 8 and src host {FWS4}",
                 send_from(topology, topology.client, CLIENT_IF, [req]))
    assert n == 1, "fixed SNAT not applied on the forwarded (TC egress) path"
    assert topology.client.agent("ping", host=SRV4)["received"] > 0, \
        f"fixed SNAT ping round-trip failed\n{lfw.daemon_log()}"


def test_masquerade_stateful_tcp_and_udp_round_trip(lfw, topology):
    """Stateful firewall + masquerade: a full TCP 3-way handshake + data
    transfer and a UDP request/reply succeed end-to-end. Verifies that:
      - outbound SYN creates the SNAT flow,
      - inbound SYN-ACK de-NATs and matches `state established`,
      - subsequent outbound client ACK/data/FIN classify as `established`
        (via lfw_nat_fwd cross-checked against lfw_flows), never `invalid`,
      - IPv4 + TCP/UDP checksums are accepted by both Linux stacks."""
    lfw.load(STATEFUL_RULES)
    tcp_srv = topology.srv.spawn("tcp_server", ports=[18080])
    udp_srv = topology.srv.spawn("udp_server", ports=[18081])
    try:
        res_tcp = topology.client.agent("tcp_connect", host=SRV4, port=18080, timeout=2.0)
        assert res_tcp["ok"], f"stateful NAT TCP failed: {res_tcp}\n{lfw.daemon_log()}"
        res_udp = topology.client.agent("udp_query", host=SRV4, port=18081, timeout=2.0)
        assert res_udp["ok"], f"stateful NAT UDP failed: {res_udp}\n{lfw.daemon_log()}"
    finally:
        tcp_srv.terminate()
        udp_srv.terminate()


def test_removed_mapping_is_never_resurrected(lfw, topology, scapy_available):
    """Audit PART 6 item 12: NAT state lives solely in `lfw_flows`. Once a flow
    is removed from `lfw_flows` (expiry or deletion), a reply arriving on the
    NAT IP is NEVER de-NAT'd or delivered to the internal host."""
    lfw.load(RULES)

    # La requête sortante traverse la pile noyau (repli M2) : dst = MAC du
    # pare-feu (PACKET_HOST), sinon ip_forward la détruit silencieusement.
    # La réponse forgée, elle, n'est vue que du XDP (redirection, dst MAC
    # réécrite) : son en-tête Ethernet reste libre.
    req = (f'Ether(dst="{topology.macs[FW_IF]}")/IP(src="{CLIENT4}", dst="{SRV4}")/'
           f'ICMP(type=8, id=0x2345, seq=1)')
    reply = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{SRV4}", dst="{FWS4}")/'
             f'ICMP(type=0, id=0x2345, seq=1)')

    # 1) Control: outbound request creates the SNAT mapping in lfw_flows.
    n_req = sniff_on(topology.srv, SRV_IF, f"icmp and icmp[icmptype] == 8 and src host {FWS4}",
                     send_from(topology, topology.client, CLIENT_IF, [req]))
    assert n_req == 1, "control: outbound request should be SNAT'd"

    def forged_reply():
        return topology.srv.agent("send", iface=SRV_IF, packets=[reply])

    # 2) Control: reply is de-NAT'd and delivered to CLIENT4 while flow is alive.
    n = sniff_on(topology.client, CLIENT_IF, f"icmp and icmp[icmptype] == 0 and dst host {CLIENT4}",
                 forged_reply)
    assert n == 1, "control: reply should be de-NAT'd while mapping is alive"

    # 3) Remove all flows from pinned lfw_flows (simulating flow expiry/removal;
    #    lfw_flows is non-LRU HASH since 39fac4e so floods cannot evict it).
    flows_pin = str(next(lfw.pin_dir.glob("v*/lfw_flows")))
    deleted = _clear_pinned_bpf_hash(flows_pin)
    assert deleted >= 1, f"expected at least one flow in {flows_pin}, deleted {deleted}"

    # 4) Same forged reply: mapping is gone -> NEVER de-NAT'd or resurrected.
    n = sniff_on(topology.client, CLIENT_IF, f"icmp and icmp[icmptype] == 0 and dst host {CLIENT4}",
                 forged_reply)
    assert n == 0, (f"resurrection: {n} reply(ies) delivered to internal host "
                    "after flow removal from lfw_flows (audit PART 6 item 12)")
