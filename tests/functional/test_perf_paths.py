"""Performance fast-path functional tests (P3 inspect tombstone, P1 LPM + LRU
route cache): verifies both dataplane semantics and deduplication invariants on
a live Linux kernel.
"""

import json
import time

from conftest import CLIENT4, CLIENT_IF, FW4, FW_IF, FWS_IF, SRV4

ROUTED_NET = "10.78.0.0/24"
CLIENTS_NET = "10.77.0.0/24"

SLOW_DROP_SCRIPT = """\
    --!strict
    function probe(pkt)
        -- Spin briefly (~10ms) so an entire burst of packets arrives while
        -- inspection is in flight, exercising the P3 LFW_PENDING tombstone.
        local acc = 0
        for i = 1, 2000000 do
            acc += i
        end
        return acc > 0
    end
"""


def test_p3_inspect_tombstone_dedups_burst_uploads(lfw, topology, scapy_available):
    """P3: a burst of 20 identical 5-tuple packets hitting an `inspect` rule
    while the Luau worker is still evaluating packet #1 must produce exactly 1
    ring-buffer upload (LFW_PENDING tombstone suppresses duplicates)."""
    lfw.load(f"""
        ingress on "{FW_IF}" {{
            policy drop;
            rule "probe" inspect udp dport 19999 with limit 1000/s, on-miss drop;
        }}
    """, script=SLOW_DROP_SCRIPT)

    pkt = (f'Ether(dst="ff:ff:ff:ff:ff:ff")/IP(src="{CLIENT4}", dst="{FW4}")/'
           f'UDP(sport=45555, dport=19999)/b"burst"')
    topology.client.agent("send", iface=CLIENT_IF, packets=[pkt] * 20)
    time.sleep(0.3)

    stats = json.loads(lfw.cli("stats", "--json").stdout)
    uploads = stats["uploads"]["packets"]
    assert uploads == 1, f"P3 tombstone should dedup burst to 1 upload, got {uploads}: {stats}"


def test_p1_lpm_broad_before_specific_preserves_first_match(lfw, topology):
    """P1: when a broader route (`10.0.0.0/8`) precedes a narrower route
    (`10.78.0.0/24`), the LPM fast path must omit the shadowed narrower prefix
    and attribute redirects to the earlier broader route (DSL first-match)."""
    lfw.load(f"""
        route "broad"      to 10.0.0.0/8    via "{FWS_IF}";
        route "narrow"     to {ROUTED_NET}  via "{FWS_IF}";
        route "to-clients" to {CLIENTS_NET} via "{FW_IF}";
        ingress on "{FW_IF}"  {{ policy drop; rule "out"  allow to {ROUTED_NET}; }}
        ingress on "{FWS_IF}" {{ policy drop; rule "back" allow to {CLIENTS_NET}; }}
    """)
    assert topology.client.agent("ping", host=SRV4)["received"] > 0, \
        f"LPM broad-before-specific ping failed\n{lfw.daemon_log()}"

    stats = json.loads(lfw.cli("stats", "--json").stdout)
    redirs = {r["route"]: r["packets"] for r in stats["redirects"]}
    assert redirs.get("broad", 0) >= 1, f"expected 'broad' to win first-match, got {stats['redirects']}"
    assert redirs.get("narrow", 0) == 0, f"shadowed 'narrow' must not match, got {stats['redirects']}"


def test_p1_policy_route_lru_cache_and_reload_invalidation(lfw, topology):
    """P1: policy routes (matching `from` + `to`) use the epoch-tagged LRU
    route cache, forward cleanly across multiple packets, and invalidate
    atomically on reload when the winning route name changes."""
    lfw.load(f"""
        route "policy-v1"  from {CLIENTS_NET} to {ROUTED_NET} via "{FWS_IF}";
        route "to-clients" from {ROUTED_NET}  to {CLIENTS_NET} via "{FW_IF}";
        ingress on "{FW_IF}"  {{ policy drop; rule "out"  allow to {ROUTED_NET}; }}
        ingress on "{FWS_IF}" {{ policy drop; rule "back" allow to {CLIENTS_NET}; }}
    """, name="r1")
    assert topology.client.agent("ping", host=SRV4, count=5)["received"] > 0, \
        f"policy-route v1 ping failed\n{lfw.daemon_log()}"
    s1 = json.loads(lfw.cli("stats", "--json").stdout)
    r1 = {r["route"]: r["packets"] for r in s1["redirects"]}
    assert r1.get("policy-v1", 0) >= 1 and r1.get("to-clients", 0) >= 1, s1["redirects"]

    # Reload with swapped order (changes route_id from 1 to 2) and new name:
    # epoch bump must invalidate the LRU route cache immediately.
    lfw.load(f"""
        route "to-clients" from {ROUTED_NET}  to {CLIENTS_NET} via "{FW_IF}";
        route "policy-v2"  from {CLIENTS_NET} to {ROUTED_NET} via "{FWS_IF}";
        ingress on "{FW_IF}"  {{ policy drop; rule "out"  allow to {ROUTED_NET}; }}
        ingress on "{FWS_IF}" {{ policy drop; rule "back" allow to {CLIENTS_NET}; }}
    """, name="r2")
    assert topology.client.agent("ping", host=SRV4, count=5)["received"] > 0, \
        f"policy-route v2 ping failed after reload\n{lfw.daemon_log()}"
    s2 = json.loads(lfw.cli("stats", "--json").stdout)
    r2 = {r["route"]: r["packets"] for r in s2["redirects"]}
    assert r2.get("policy-v2", 0) >= 1, f"stale LRU route cache served after reload: {s2['redirects']}"
