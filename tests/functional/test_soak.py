"""M5.4 Soak & Inspect-Under-Load functional tests for lfwall."""

import json
import threading
import time

from conftest import CLIENT4, CLIENT_IF, FW4, FW_IF, wait_until

CHAIN = f'ingress on "{FW_IF}"'

FATAL_LOG_MARKERS = (
    "sigsegv",
    "sigabrt",
    "sigsys",
    "fatal",
    "abort",
    "panic",
    "terminate called",
    "sanitizer",
    "lancement du worker impossible",
    "inspection impossible",
)


def connects(topology, port, host=FW4, **kw):
    return topology.client.agent("tcp_connect", host=host, port=port, **kw)["ok"]


def sniffed(topology, bpf_filter, packets, timeout=1.5, **match):
    sniffer = topology.fw.spawn(
        "sniff", iface=FW_IF, bpf_filter=bpf_filter, timeout=timeout, **match
    )
    topology.client.agent("send", iface=CLIENT_IF, packets=packets)
    out, _ = sniffer.communicate(timeout=10)
    return json.loads(out.strip().splitlines()[-1])["count"]


def _assert_daemon_healthy(lfw, *, allow_policy_fallback=False):
    assert lfw.daemon is not None and lfw.daemon.poll() is None, (
        f"lfwalld exited unexpectedly\n{lfw.daemon_log()}"
    )
    status = json.loads(lfw.cli("status", "--json").stdout)
    assert status["revision"] >= 1, status
    log = lfw.daemon_log()
    low = log.lower()
    for marker in FATAL_LOG_MARKERS:
        assert marker not in low, f"fatal marker {marker!r} in daemon log:\n{log}"
    if not allow_policy_fallback:
        assert "→ policy" not in log, f"unexpected worker/Luau fallback to policy:\n{log}"
        assert "worker perdu" not in low, f"unexpected worker loss:\n{log}"


def test_inspect_under_sustained_load(lfw, topology, servers, scapy_available):
    """Sustained multi-flow UDP/TCP inspect burst across the 4-worker pool,
    exercising `fw.log(...)` and `fw.set("seen_ips"):add(pkt.ip.src, 60)`,
    verdict caching on repeat packets, and post-burst responsiveness."""
    servers(tcp=[19001, 19002], udp=[19001, 19002])

    rules = f"""
        set seen_ips = {{}} dynamic;

        {CHAIN} {{
            policy drop;
            rule "seen_gate" drop from seen_ips and udp dport 19099;
            rule "probe" inspect tcp dport 19001..19002 or udp dport 19001..19002 with limit 10000/s, on-miss drop;
        }}
    """
    # In lfwall Luau `inspect`, returning `false` allows and `true` drops.
    script = """\
        --!strict
        function probe(pkt)
            local dport = 0
            if pkt.udp then
                dport = pkt.udp.dport
            elseif pkt.tcp then
                dport = pkt.tcp.dport
            end
            fw.log("info", "soak-inspect", {src = pkt.ip.src, dport = dport})
            fw.set("seen_ips"):add(pkt.ip.src, 60)
            if dport == 19001 then
                return false
            end
            return true
        end
    """
    lfw.load(rules, script=script)

    dst_mac = topology.macs[FW_IF]

    # Wave 1: 20 distinct UDP flows toward allowed port 19001.
    topology.client.agent(
        "flood",
        iface=CLIENT_IF,
        count=20,
        start=41000,
        template=(
            f'Ether(dst="{dst_mac}")/IP(src="{CLIENT4}", dst="{FW4}")/'
            f'UDP(sport=i, dport=19001)/Raw(b"w1")'
        ),
    )
    time.sleep(0.15)

    # Wave 2: 20 distinct UDP flows toward blocked port 19002.
    topology.client.agent(
        "flood",
        iface=CLIENT_IF,
        count=20,
        start=41100,
        template=(
            f'Ether(dst="{dst_mac}")/IP(src="{CLIENT4}", dst="{FW4}")/'
            f'UDP(sport=i, dport=19002)/Raw(b"w2")'
        ),
    )
    time.sleep(0.15)

    # Wave 3: 20 distinct TCP SYN flows toward allowed port 19001 (60 flows total).
    topology.client.agent(
        "flood",
        iface=CLIENT_IF,
        count=20,
        start=41200,
        template=(
            f'Ether(dst="{dst_mac}")/IP(src="{CLIENT4}", dst="{FW4}")/'
            f'TCP(sport=i, dport=19001, flags="S")'
        ),
    )

    # Allow the 4-worker pool to finish all in-flight inspections and populate `lfw_verdicts`.
    assert wait_until(
        lambda: json.loads(lfw.cli("stats", "--json").stdout)["uploads"]["packets"] >= 40,
        timeout=5.0,
    ), f"expected inspect uploads from multi-flow burst: {lfw.cli('stats', '--json').stdout}"
    time.sleep(0.4)

    # Send repeat packets on already-inspected flows so `lfw_verdicts` cache hits fire.
    topology.client.agent(
        "flood",
        iface=CLIENT_IF,
        count=20,
        start=41000,
        template=(
            f'Ether(dst="{dst_mac}")/IP(src="{CLIENT4}", dst="{FW4}")/'
            f'UDP(sport=i, dport=19001)/Raw(b"hit")'
        ),
    )
    topology.client.agent(
        "flood",
        iface=CLIENT_IF,
        count=20,
        start=41100,
        template=(
            f'Ether(dst="{dst_mac}")/IP(src="{CLIENT4}", dst="{FW4}")/'
            f'UDP(sport=i, dport=19002)/Raw(b"hit")'
        ),
    )
    # Also probe `seen_gate` to prove `fw.set("seen_ips"):add(pkt.ip.src, 60)` updated BPF state.
    topology.client.agent(
        "send",
        iface=CLIENT_IF,
        packets=[
            f'Ether(dst="{dst_mac}")/IP(src="{CLIENT4}", dst="{FW4}")/'
            f'UDP(sport=41999, dport=19099)/Raw(b"seen")'
        ],
    )
    time.sleep(0.2)

    _assert_daemon_healthy(lfw)

    stats = json.loads(lfw.cli("stats", "--json").stdout)
    assert stats["uploads"]["packets"] >= 1, stats
    assert stats["cache_hits"]["packets"] >= 1, (
        f"expected cache_hits >= 1 on repeat packets, got {stats}"
    )
    seen_cnt = next(
        (c for c in stats["counters"] if (c.get("label") or "").endswith("« seen_gate »")),
        None,
    )
    assert seen_cnt and seen_cnt["packets"] >= 1, (
        f"expected seen_ips populated by Luau fw.set():add(..., 60), got {stats['counters']}"
    )

    # Fresh post-burst TCP checks (brand-new flows, verifying worker pool is unwedged).
    assert connects(topology, 19001, timeout=4.0), (
        f"post-burst TCP allow failed\n{lfw.daemon_log()}"
    )
    assert not connects(topology, 19002, timeout=2.5), (
        "post-burst TCP blocked port unexpectedly succeeded"
    )

    # Fresh post-burst UDP checks: first packet populates cache (on-miss drop),
    # second packet on the same 5-tuple enforces the Luau verdict via cache.
    udp_allow_pkt = (
        f'Ether(dst="{dst_mac}")/IP(src="{CLIENT4}", dst="{FW4}")/'
        f'UDP(sport=49001, dport=19001)/Raw(b"post-allow")'
    )
    udp_drop_pkt = (
        f'Ether(dst="{dst_mac}")/IP(src="{CLIENT4}", dst="{FW4}")/'
        f'UDP(sport=49002, dport=19002)/Raw(b"post-drop")'
    )
    topology.client.agent("send", iface=CLIENT_IF, packets=[udp_allow_pkt, udp_drop_pkt])
    time.sleep(0.3)
    assert (
        sniffed(
            topology,
            f"udp and dst host {FW4} and dst port 19001",
            [udp_allow_pkt],
            timeout=1.5,
        )
        == 1
    ), "post-burst UDP allow failed"
    assert (
        sniffed(
            topology,
            f"udp and dst host {FW4} and dst port 19002",
            [udp_drop_pkt],
            timeout=1.5,
        )
        == 0
    ), "post-burst UDP blocked port unexpectedly passed"

    _assert_daemon_healthy(lfw)


def test_inspect_hot_reload_storm(lfw, topology, servers, scapy_available):
    """5 rapid hot reloads alternating Luau inspect verdict (allow <-> drop)
    under concurrent inspect traffic; verifies every reload succeeds, stale
    cached verdicts from earlier epochs are never served, and final traffic
    cleanly enforces the final revision."""
    servers(tcp=[19022])

    rule = (
        f'{CHAIN} {{ policy drop; '
        f'rule "probe" inspect tcp dport 19022 with limit 10000/s, on-miss drop; }}'
    )
    # In lfwall Luau `inspect`, `true` = drop and `false` = allow.
    script_drop = """\
        --!strict
        function probe(pkt)
            return true
        end
    """
    script_allow = """\
        --!strict
        function probe(pkt)
            return false
        end
    """

    dst_mac = topology.macs[FW_IF]
    fixed_sport = 42000
    fixed_syn = (
        f'Ether(dst="{dst_mac}")/IP(src="{CLIENT4}", dst="{FW4}")/'
        f'TCP(sport={fixed_sport}, dport=19022, flags="S")'
    )

    # Baseline (rev 1): drop, warm cache for `fixed_sport` as DROP.
    lfw.load(rule, script=script_drop, name="baseline_drop")
    topology.client.agent("send", iface=CLIENT_IF, packets=[fixed_syn])
    time.sleep(0.3)
    assert (
        sniffed(
            topology,
            f"tcp and dst host {FW4} and dst port 19022 and src port {fixed_sport}",
            [fixed_syn],
            timeout=1.2,
        )
        == 0
    ), "baseline drop must block fixed flow"

    before_uploads = json.loads(lfw.cli("stats", "--json").stdout)["uploads"]["packets"]

    stop_traffic = threading.Event()
    sender_errors = []
    sent_batches = 0

    def traffic_loop():
        nonlocal sent_batches
        seq = 0
        try:
            while not stop_traffic.is_set():
                start = 42100 + (seq * 10) % 5000
                topology.client.agent(
                    "flood",
                    iface=CLIENT_IF,
                    count=10,
                    start=start,
                    template=(
                        f'Ether(dst="{dst_mac}")/IP(src="{CLIENT4}", dst="{FW4}")/'
                        f'TCP(sport=i, dport=19022, flags="S")'
                    ),
                )
                topology.client.agent("send", iface=CLIENT_IF, packets=[fixed_syn])
                sent_batches += 1
                seq += 1
        except Exception as exc:  # pragma: no cover - surfaced in assertion below
            sender_errors.append(exc)

    sender = threading.Thread(target=traffic_loop, daemon=True)
    sender.start()
    try:
        # Ensure traffic is actively flowing before starting the 5 reloads.
        assert wait_until(lambda: sent_batches >= 1 or bool(sender_errors), timeout=4.0), (
            "concurrent traffic thread failed to start sending"
        )

        # 5 rapid alternating hot reloads: allow -> drop -> allow -> drop -> allow (final = allow).
        scripts = [script_allow, script_drop, script_allow, script_drop, script_allow]
        for idx, scr in enumerate(scripts, start=1):
            lfw.load(rule, script=scr, name=f"storm_{idx}")
            _assert_daemon_healthy(lfw, allow_policy_fallback=True)
    finally:
        stop_traffic.set()
        sender.join(timeout=10.0)

    assert not sender_errors, f"concurrent traffic sender failed: {sender_errors}"
    assert not sender.is_alive(), "concurrent traffic thread did not terminate cleanly"

    after_uploads = json.loads(lfw.cli("stats", "--json").stdout)["uploads"]["packets"]
    assert after_uploads > before_uploads, (
        f"expected concurrent inspect uploads during reload storm "
        f"(before={before_uploads}, after={after_uploads})"
    )

    # Final revision is `allow`: fresh TCP connect must pass cleanly (not poisoned by
    # earlier `drop` epochs).
    assert wait_until(lambda: connects(topology, 19022, timeout=2.5), timeout=6.0), (
        f"final allow revision did not pass TCP connect\n{lfw.daemon_log()}"
    )

    # Also verify the previously-cached `fixed_sport` flow (which was cached DROP in
    # earlier epochs) re-inspects under the final epoch and is now allowed.
    topology.client.agent("send", iface=CLIENT_IF, packets=[fixed_syn])
    assert wait_until(
        lambda: sniffed(
            topology,
            f"tcp and dst host {FW4} and dst port 19022 and src port {fixed_sport}",
            [fixed_syn],
            timeout=1.0,
        )
        == 1,
        timeout=5.0,
    ), f"stale DROP verdict served on fixed_sport after final allow reload\n{lfw.daemon_log()}"

    _assert_daemon_healthy(lfw, allow_policy_fallback=True)
