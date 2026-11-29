"""Functional tests for SPEC 10.6 (`lfwall stats --prom`) and M5.3 (`1.0.0` version bump)."""

import json
import re

from conftest import FW4, FW_IF


def test_version_reports_1_0_0(lfw):
    """M5.3: `lfwall version --json` reports `1.0.0`."""
    res = lfw.cli("version", "--json")
    data = json.loads(res.stdout)
    assert data["lfwall"] == "1.0.0", f"expected lfwall 1.0.0, got {data}"


def test_stats_prom_exposition_and_mutual_exclusion(lfw, topology):
    """SPEC 10.6: `lfwall stats --prom` emits Prometheus 0.0.4 text format and
    `lfwall stats --json --prom` exits non-zero."""
    lfw.load(f"""
        ingress on "{FW_IF}" {{
            policy drop;
            rule "allow-udp" allow udp dport 18190;
        }}
    """)

    udp_srv = topology.fw.spawn("udp_server", ports=[18190])
    try:
        res = topology.client.agent("udp_query", host=FW4, port=18190, timeout=2.0)
        assert res["ok"], f"UDP query failed: {res}\n{lfw.daemon_log()}"
    finally:
        udp_srv.terminate()

    prom = lfw.cli("stats", "--prom").stdout

    assert "# HELP lfwall_rule_packets_total " in prom, prom
    assert "# TYPE lfwall_rule_packets_total counter" in prom, prom
    assert "# HELP lfwall_rule_bytes_total " in prom, prom
    assert "# TYPE lfwall_rule_bytes_total counter" in prom, prom
    assert "# HELP lfwall_cache_hits_packets_total " in prom, prom
    assert "# TYPE lfwall_cache_hits_packets_total counter" in prom, prom
    assert "# HELP lfwall_inspect_uploads_packets_total " in prom, prom
    assert "# TYPE lfwall_inspect_uploads_packets_total counter" in prom, prom
    assert "# HELP lfwall_ring_drops_total " in prom, prom
    assert "# TYPE lfwall_ring_drops_total counter" in prom, prom

    rule_pkt_match = re.search(
        r'^lfwall_rule_packets_total\{id="\d+",label="[^"]*allow-udp[^"]*"\} (\d+)$',
        prom,
        re.MULTILINE,
    )
    assert rule_pkt_match and int(rule_pkt_match.group(1)) >= 1, (
        f"expected >=1 packet on allow-udp rule in:\n{prom}"
    )
    assert re.search(r"^lfwall_cache_hits_packets_total \d+$", prom, re.MULTILINE), prom
    assert re.search(r"^lfwall_ring_drops_total \d+$", prom, re.MULTILINE), prom

    bad = lfw.cli("stats", "--json", "--prom", check=False)
    assert bad.returncode != 0, f"expected --json --prom to fail, got rc=0: {bad.stdout}"
