"""Functional tests for M7.3: dynamic set persistence across restarts (SPEC 10.3)."""

import time

from conftest import CLIENT4, FW4, FW_IF, wait_until

CHAIN = f'ingress on "{FW_IF}"'

RULES = f"""\
set blocked = {{}} dynamic;

{CHAIN} {{
    policy allow;
    rule "drop_blocked" drop from blocked;
}}
"""


def connects(topology, port, host=FW4, **kw):
    return topology.client.agent("tcp_connect", host=host, port=port, **kw)["ok"]


def test_dynamic_set_persists_across_restart_and_unload(lfw, topology, servers):
    """Permanent dynamic set elements survive daemon restart + bpffs wipe;
    removed elements are NOT resurrected."""
    servers(tcp=[2324])
    lfw.load(RULES)
    assert connects(topology, 2324), "client allowed before set add"

    # Add permanent block for CLIENT4 and verify enforcement.
    lfw.cli("set", "add", "blocked", CLIENT4)
    assert not connects(topology, 2324), "CLIENT4 blocked after set add"

    # Full unload (wipes bpffs maps) + daemon restart + reload with same state_dir.
    lfw.stop(unload=True)
    lfw.start()
    lfw.load(RULES)
    assert not connects(topology, 2324), \
        "CLIENT4 must remain blocked after unload + daemon restart + reload"

    # Removing the element must persist across restart too.
    lfw.cli("set", "remove", "blocked", CLIENT4)
    assert connects(topology, 2324), "CLIENT4 allowed after set remove"

    lfw.stop(unload=True)
    lfw.start()
    lfw.load(RULES)
    assert connects(topology, 2324), \
        "removed element must not be resurrected after restart"


def test_dynamic_set_expired_entry_not_resurrected_after_restart(lfw, topology, servers):
    """A timed-out dynamic set entry that expires while the daemon is down is
    pruned on restart and never resurrected."""
    servers(tcp=[2325])
    lfw.load(RULES)
    lfw.cli("set", "add", "blocked", CLIENT4, "--timeout", "2s")
    assert not connects(topology, 2325), "CLIENT4 blocked within 2s TTL"

    # Stop daemon (wiping bpffs), wait past the 2s TTL, restart and reload.
    lfw.stop(unload=True)
    time.sleep(2.6)
    lfw.start()
    lfw.load(RULES)
    assert wait_until(lambda: connects(topology, 2325, timeout=0.5), timeout=3), \
        "expired dynamic set entry must NOT be resurrected after restart"
