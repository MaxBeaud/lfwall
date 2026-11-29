"""Functional tests for M7.5 Canary Deploy (SPEC 10.5, ABI v11).

Covers:
  - `lfwall load <file> --only <iface>` isolating the canary generation to the
    selected interface while production interfaces keep the previous generation;
  - `lfwall status --json` exposing the active canary state and clearing it on
    `promote` / `abort`;
  - `lfwall promote` activating the canary generation across all interfaces;
  - fail-closed rejection of overlapping `load`, `load --only`, `reload`, and
    `rollback` while a canary is active;
  - `lfwall abort` cleanly restoring the production policy on the canary
    interface.
"""

import json

from conftest import CLIENT4, FW4, FW_IF, FWS4, FWS_IF, SRV4


def test_canary_isolate_and_promote(lfw, topology, servers):
    """(a) `load --only FW_IF` isolates policy to FW_IF while FWS_IF keeps prod,
    `status --json` reports canary, and `promote` activates everywhere."""
    servers(tcp=[18201, 18202])

    prod_rules = f"""
        ingress on "{FW_IF}", "{FWS_IF}" {{
            policy drop;
            rule "allow-prod" allow tcp dport 18201;
        }}
    """
    canary_rules = f"""
        ingress on "{FW_IF}", "{FWS_IF}" {{
            policy drop;
            rule "allow-canary" allow tcp dport 18202;
        }}
    """

    lfw.load(prod_rules, name="prod")
    st_prod = json.loads(lfw.cli("status", "--json").stdout)
    assert st_prod["canary"] is None, f"expected no canary initially, got {st_prod}"
    prod_rev = st_prod["revision"]
    prod_gen = st_prod["generation"]

    # Production baseline: 18201 allowed, 18202 dropped on both interfaces.
    assert topology.client.agent("tcp_connect", host=FW4, port=18201, timeout=1.0)["ok"]
    assert not topology.client.agent("tcp_connect", host=FW4, port=18202, timeout=0.5)["ok"]
    assert topology.srv.agent("tcp_connect", host=FWS4, port=18201, timeout=1.0)["ok"]
    assert not topology.srv.agent("tcp_connect", host=FWS4, port=18202, timeout=0.5)["ok"]

    # Deploy canary on FW_IF only.
    lfw.load(canary_rules, "--only", FW_IF, name="canary")
    st_canary = json.loads(lfw.cli("status", "--json").stdout)
    assert st_canary["revision"] == prod_rev, f"prod revision must stay active: {st_canary}"
    assert st_canary["generation"] == prod_gen, f"prod generation must stay active: {st_canary}"
    assert st_canary["canary"] is not None, f"expected active canary in status: {st_canary}"
    canary_rev = st_canary["canary"]["revision"]
    canary_gen = st_canary["canary"]["generation"]
    assert canary_rev > prod_rev, st_canary
    assert canary_gen != prod_gen, st_canary
    assert st_canary["canary"]["ifaces"] == [FW_IF], st_canary

    # FW_IF runs canary policy (18202 allowed, 18201 dropped).
    assert topology.client.agent("tcp_connect", host=FW4, port=18202, timeout=1.0)["ok"], \
        f"canary port 18202 should be allowed on {FW_IF} (from {CLIENT4})"
    assert not topology.client.agent("tcp_connect", host=FW4, port=18201, timeout=0.5)["ok"], \
        f"prod port 18201 should be dropped on canary iface {FW_IF}"

    # FWS_IF keeps production policy (18201 allowed, 18202 dropped).
    assert topology.srv.agent("tcp_connect", host=FWS4, port=18201, timeout=1.0)["ok"], \
        f"prod port 18201 should stay allowed on {FWS_IF} (from {SRV4})"
    assert not topology.srv.agent("tcp_connect", host=FWS4, port=18202, timeout=0.5)["ok"], \
        f"canary port 18202 should stay dropped on prod iface {FWS_IF}"

    # Promote activates canary everywhere and clears canary state.
    lfw.cli("promote")
    st_after = json.loads(lfw.cli("status", "--json").stdout)
    assert st_after["canary"] is None, f"canary should be cleared after promote: {st_after}"
    assert st_after["revision"] == canary_rev, st_after
    assert st_after["generation"] == canary_gen, st_after

    assert topology.client.agent("tcp_connect", host=FW4, port=18202, timeout=1.0)["ok"]
    assert not topology.client.agent("tcp_connect", host=FW4, port=18201, timeout=0.5)["ok"]
    assert topology.srv.agent("tcp_connect", host=FWS4, port=18202, timeout=1.0)["ok"]
    assert not topology.srv.agent("tcp_connect", host=FWS4, port=18201, timeout=0.5)["ok"]


def test_canary_rejects_overlap_and_abort_restores_prod(lfw, topology, servers):
    """(b) Active canary rejects overlapping `load`/`reload`/`rollback`, and
    `abort` cleanly restores production on FW_IF."""
    servers(tcp=[18203, 18204])

    # Promote and abort fail cleanly when no canary is active.
    assert lfw.cli("promote", check=False).returncode != 0
    assert lfw.cli("abort", check=False).returncode != 0

    prod_rules = f"""
        ingress on "{FW_IF}", "{FWS_IF}" {{
            policy drop;
            rule "allow-prod" allow tcp dport 18203;
        }}
    """
    canary_rules = f"""
        ingress on "{FW_IF}", "{FWS_IF}" {{
            policy drop;
            rule "allow-canary" allow tcp dport 18204;
        }}
    """

    lfw.load(prod_rules, name="prod")
    st_prod = json.loads(lfw.cli("status", "--json").stdout)
    prod_rev = st_prod["revision"]
    prod_gen = st_prod["generation"]

    assert topology.client.agent("tcp_connect", host=FW4, port=18203, timeout=1.0)["ok"]
    assert not topology.client.agent("tcp_connect", host=FW4, port=18204, timeout=0.5)["ok"]

    # Deploy canary on FW_IF.
    lfw.load(canary_rules, "--only", FW_IF, name="canary")
    assert topology.client.agent("tcp_connect", host=FW4, port=18204, timeout=1.0)["ok"]
    assert not topology.client.agent("tcp_connect", host=FW4, port=18203, timeout=0.5)["ok"]
    assert topology.srv.agent("tcp_connect", host=FWS4, port=18203, timeout=1.0)["ok"]

    # Overlapping load / load --only / reload / rollback must fail closed.
    r_load = lfw.load(prod_rules, name="overlap", check=False)
    assert r_load.returncode != 0 and "canary actif" in r_load.stderr, r_load.stderr
    r_only = lfw.load(prod_rules, "--only", FWS_IF, name="overlap2", check=False)
    assert r_only.returncode != 0 and "canary actif" in r_only.stderr, r_only.stderr
    r_reload = lfw.cli("reload", check=False)
    assert r_reload.returncode != 0 and "canary actif" in r_reload.stderr, r_reload.stderr
    r_rb = lfw.cli("rollback", check=False)
    assert r_rb.returncode != 0 and "canary actif" in r_rb.stderr, r_rb.stderr

    # Abort clears canary and restores production on FW_IF.
    lfw.cli("abort")
    st_after = json.loads(lfw.cli("status", "--json").stdout)
    assert st_after["canary"] is None, f"canary should be cleared after abort: {st_after}"
    assert st_after["revision"] == prod_rev, st_after
    assert st_after["generation"] == prod_gen, st_after

    assert topology.client.agent("tcp_connect", host=FW4, port=18203, timeout=1.0)["ok"], \
        f"prod port 18203 should be restored on {FW_IF} after abort"
    assert not topology.client.agent("tcp_connect", host=FW4, port=18204, timeout=0.5)["ok"], \
        f"canary port 18204 should be dropped on {FW_IF} after abort"
    assert topology.srv.agent("tcp_connect", host=FWS4, port=18203, timeout=1.0)["ok"]

    # Normal load succeeds again once canary has been aborted.
    lfw.load(canary_rules, name="full_after_abort")
    assert topology.client.agent("tcp_connect", host=FW4, port=18204, timeout=1.0)["ok"]
    assert topology.srv.agent("tcp_connect", host=FWS4, port=18204, timeout=1.0)["ok"]
