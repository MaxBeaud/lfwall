"""Functional tests for M7.1 (`lfwall flows`) and M7.2 (configurable conntrack
timeouts: global `ct timeouts { ... }` + per-rule `with timeout <dur>`).
"""

import json
import time

from conftest import CLIENT4, FW4, FW_IF, FWS4, FWS_IF, SRV4

ROUTED_NET = "10.78.0.0/24"
CLIENTS_NET = "10.77.0.0/24"


def test_flows_lists_active_and_nat_flows(lfw, topology):
    """M7.1: `lfwall flows --json` lists live conntrack flows with remaining TTL,
    state, and NAT origin (`--nat`, `--proto`)."""
    lfw.load(f"""
        route "to-clients" to {CLIENTS_NET} via "{FW_IF}";
        route "to-srv"     to {ROUTED_NET}  via "{FWS_IF}";
        ingress on "{FW_IF}" {{
            policy drop;
            rule "est" allow state established;
            rule "udp" allow udp to {ROUTED_NET} dport 18181 state new;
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
    """)
    udp_srv = topology.srv.spawn("udp_server", ports=[18181])
    try:
        res = topology.client.agent("udp_query", host=SRV4, port=18181, timeout=2.0)
        assert res["ok"], f"NAT UDP query failed: {res}\n{lfw.daemon_log()}"

        data = json.loads(lfw.cli("flows", "--json", "--nat", "--proto", "udp").stdout)
        matches = [
            f for f in data["flows"]
            if f["proto"] == "udp" and f["dst"] == SRV4 and f["dport"] == 18181
        ]
        assert len(matches) >= 1, f"expected NAT UDP flow in `lfwall flows`, got {data}"
        f = matches[0]
        assert f["nat"] is True and f["nat_src"] == CLIENT4 and f["src"] == FWS4, f
        assert f["state"] == "established" and 1 <= f["ttl_s"] <= 60, f
    finally:
        udp_srv.terminate()


def test_global_ct_timeouts_expire_udp_flow(lfw, topology):
    """M7.2 (SPEC 10.4): global `ct timeouts { udp 2s; }` shortens UDP conntrack
    expiry to 2 s — visible in `lfwall flows --json` and enforced by `lfw_flows`."""
    lfw.load(f"""
        ct timeouts {{
            udp 2s;
        }}
        ingress on "{FW_IF}" {{
            policy drop;
            rule "est" allow state established;
            rule "u"   allow udp dport 18182 state new;
        }}
    """)
    udp_srv = topology.fw.spawn("udp_server", ports=[18182])
    try:
        res = topology.client.agent("udp_query", host=FW4, port=18182, timeout=2.0)
        assert res["ok"], f"UDP query failed: {res}"

        before = json.loads(lfw.cli("flows", "--json", "--proto", "udp").stdout)
        u_flows = [f for f in before["flows"] if f["dport"] == 18182]
        assert len(u_flows) == 1 and u_flows[0]["timeout_s"] == 2, f"expected 2s timeout, got {before}"

        time.sleep(2.4)
        after = json.loads(lfw.cli("flows", "--json", "--proto", "udp").stdout)
        u_after = [f for f in after["flows"] if f["dport"] == 18182]
        assert len(u_after) == 0, f"UDP flow should have expired after 2s, still present: {u_after}"
    finally:
        udp_srv.terminate()


def test_per_rule_timeout_overrides_global(lfw, topology):
    """M7.2 (SPEC 10.4): per-rule `with timeout 2s` overrides the global timeout
    for flows created by that rule while other flows keep the global timeout."""
    lfw.load(f"""
        ct timeouts {{
            udp 60s;
        }}
        ingress on "{FW_IF}" {{
            policy drop;
            rule "est"   allow state established;
            rule "short" allow udp dport 18183 state new with timeout 2s;
            rule "long"  allow udp dport 18184 state new;
        }}
    """)
    udp_srv = topology.fw.spawn("udp_server", ports=[18183, 18184])
    try:
        assert topology.client.agent("udp_query", host=FW4, port=18183, timeout=2.0)["ok"]
        assert topology.client.agent("udp_query", host=FW4, port=18184, timeout=2.0)["ok"]

        before = json.loads(lfw.cli("flows", "--json", "--proto", "udp").stdout)["flows"]
        by_port = {f["dport"]: f for f in before if f["dport"] in (18183, 18184)}
        assert by_port[18183]["timeout_s"] == 2, by_port
        assert by_port[18184]["timeout_s"] == 60, by_port

        time.sleep(2.4)
        after = json.loads(lfw.cli("flows", "--json", "--proto", "udp").stdout)["flows"]
        ports_left = {f["dport"] for f in after}
        assert 18183 not in ports_left, f"per-rule 2s flow did not expire: {after}"
        assert 18184 in ports_left, f"60s global flow expired prematurely: {after}"
    finally:
        udp_srv.terminate()
