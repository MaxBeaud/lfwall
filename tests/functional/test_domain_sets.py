"""Functional tests for M7.4: domain sets & DNS allowlist with TTL/2 refresh (SPEC 10.3)."""

import json
import time

from conftest import FW4, FW_IF, wait_until

CHAIN = f'ingress on "{FW_IF}"'


def connects(topology, port, host=FW4, **kw):
    return topology.client.agent("tcp_connect", host=host, port=port, **kw)["ok"]


# Minimal local UDP DNS server run inside the `fw` netns so lfwalld resolves
# test domains deterministically without external internet access.
DNS_SERVER_SCRIPT = r"""
import json, socket, struct, sys

port_file = sys.argv[1]
zone_file = sys.argv[2]

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 0))
port = sock.getsockname()[1]
with open(port_file, "w") as f:
    f.write(str(port))

def parse_qname(data, off):
    labels = []
    while off < len(data):
        n = data[off]
        off += 1
        if n == 0:
            break
        labels.append(data[off:off + n].decode("ascii", "replace"))
        off += n
    return ".".join(labels).lower(), off

while True:
    data, addr = sock.recvfrom(1500)
    if len(data) < 12:
        continue
    tid = data[:2]
    qname, off = parse_qname(data, 12)
    if off + 4 > len(data):
        continue
    qtype, qclass = struct.unpack("!HH", data[off:off + 4])
    question = data[12:off + 4]
    try:
        with open(zone_file) as f:
            zone = json.load(f)
    except Exception:
        zone = {}

    entry = zone.get(qname)
    if entry is None:
        # NXDOMAIN (RCODE = 3)
        hdr = tid + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0)
        sock.sendto(hdr + question, addr)
        continue

    ttl = int(entry.get("ttl", 4))
    answers = b""
    ancount = 0
    if qtype == 1:
        for ip in entry.get("A", []):
            answers += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip)
            ancount += 1
    elif qtype == 28:
        for ip in entry.get("AAAA", []):
            answers += b"\xc0\x0c" + struct.pack("!HHIH", 28, 1, ttl, 16) + socket.inet_pton(socket.AF_INET6, ip)
            ancount += 1
    hdr = tid + struct.pack("!HHHHH", 0x8180, 1, ancount, 0, 0)
    sock.sendto(hdr + question + answers, addr)
"""


def start_dns_server(topology, tmp_path, initial_zone):
    script = tmp_path / "dns_srv.py"
    port_file = tmp_path / "dns_port.txt"
    zone_file = tmp_path / "dns_zone.json"
    script.write_text(DNS_SERVER_SCRIPT)
    zone_file.write_text(json.dumps(initial_zone))
    proc = topology.fw.popen("python3", str(script), str(port_file), str(zone_file))
    deadline = time.time() + 3.0
    while time.time() < deadline:
        if port_file.exists() and port_file.read_text().strip():
            return int(port_file.read_text().strip()), zone_file, proc
        time.sleep(0.05)
    raise RuntimeError("local test DNS server failed to bind")


def test_inline_domain_rule_refresh_and_nxdomain_fail_closed(lfw, topology, servers, tmp_path):
    """Inline `to domain "api.example.test"` resolves A record with DNS TTL,
    refreshes at TTL/2 when IP rotates, and fails closed when domain turns NXDOMAIN."""
    servers(tcp=[8081])
    port, zone_file, proc = start_dns_server(
        topology, tmp_path, {"api.example.test": {"A": ["198.51.100.99"], "ttl": 2}}
    )
    try:
        lfw.stop(unload=False)
        lfw.env["LFWALL_DNS_SERVER"] = f"127.0.0.1:{port}"
        lfw.start()

        rules = f"""\
{CHAIN} {{
    policy drop;
    rule "allow_api" allow to domain "api.example.test" tcp dport 8081;
}}
"""
        lfw.load(rules)

        # Initially points to 198.51.100.99, NOT FW4 -> traffic to FW4 must be dropped.
        assert not connects(topology, 8081), "FW4 must be dropped before DNS points to it"

        # Rotate DNS record to FW4 (TTL=2s -> refresher updates within ~1-2s).
        zone_file.write_text(json.dumps({"api.example.test": {"A": [FW4], "ttl": 2}}))
        assert wait_until(lambda: connects(topology, 8081, timeout=0.5), timeout=6), \
            "TTL/2 background refresh must allow FW4 after DNS update"

        # Now switch domain to NXDOMAIN -> stale IP must be removed (fail-closed).
        zone_file.write_text(json.dumps({}))
        assert wait_until(lambda: not connects(topology, 8081, timeout=0.5), timeout=6), \
            "NXDOMAIN must fail closed and drop traffic to FW4"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()


def test_cli_set_add_domain_and_restart_persistence(lfw, topology, servers, tmp_path):
    """`set allow_domains dynamic;` + `lfwall set add allow_domains domain ...`
    allows traffic and survives daemon restart (re-resolved asynchronously on reload)."""
    servers(tcp=[8082])
    port, _zone_file, proc = start_dns_server(
        topology, tmp_path, {"cdn.example.test": {"A": [FW4], "ttl": 30}}
    )
    try:
        lfw.stop(unload=False)
        lfw.env["LFWALL_DNS_SERVER"] = f"127.0.0.1:{port}"
        lfw.start()

        rules = f"""\
set allow_domains dynamic;

{CHAIN} {{
    policy drop;
    rule "allow_cdn" allow to allow_domains tcp dport 8082;
}}
"""
        lfw.load(rules)
        assert not connects(topology, 8082), "empty dynamic domain set drops traffic"

        lfw.cli("set", "add", "allow_domains", "domain", "cdn.example.test")
        assert connects(topology, 8082), "domain added via CLI allows FW4"

        # Restart daemon (unload wipes bpffs) -> persisted domain must re-resolve
        # asynchronously via DnsRefresher after reload (O14).
        lfw.stop(unload=True)
        lfw.start()
        lfw.load(rules)
        assert wait_until(lambda: connects(topology, 8082, timeout=0.5), timeout=5), \
            "persisted domain must re-resolve after restart"

        # Remove domain via CLI -> FW4 blocked again.
        lfw.cli("set", "remove", "allow_domains", "domain", "cdn.example.test")
        assert not connects(topology, 8082), "removed domain must block FW4"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except Exception:
            proc.kill()
