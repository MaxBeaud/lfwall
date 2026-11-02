"""Tests fonctionnels lfwall : vrai noyau, vrais paquets.

Topologie (créée une fois par session) :

    netns client                 netns fw (lfwall chargé ici)
    lfwc0 10.77.0.1/24  ◄─veth─► lfwf0 10.77.0.2/24   ← XDP ingress
          10.77.0.50 (secondaire)
          fd77::1/64                   fd77::2/64

Chaque test écrit un `rules.fw`, le charge avec `lfwall load` dans le netns
fw (état, maps épinglées et bpffs privés : rien ne touche /sys/fs/bpf/lfwall
ni /var/lib/lfwall), puis génère du trafic depuis le netns client.

Exige root (CAP_NET_ADMIN + CAP_BPF) ; sinon toute la suite est ignorée.

    sudo env PATH="$PATH" python3 -m pytest tests/functional -v

Variables : LFWALL_BIN (défaut build/lfwall), LFWALL_BPF_OBJECT
(défaut build/lfwall.bpf.o).
"""

import json
import os
import shutil
import subprocess
import sys
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
AGENT = Path(__file__).with_name("agent.py")
LFWALL = Path(os.environ.get("LFWALL_BIN", ROOT / "build" / "lfwall"))
BPF_OBJECT = Path(os.environ.get("LFWALL_BPF_OBJECT", ROOT / "build" / "lfwall.bpf.o"))

CLIENT_IF, FW_IF = "lfwc0", "lfwf0"
CLIENT4, CLIENT4_ALT, FW4 = "10.77.0.1", "10.77.0.50", "10.77.0.2"
CLIENT6, FW6 = "fd77::1", "fd77::2"


def _missing_prereq():
    if os.geteuid() != 0:
        return "root requis (CAP_NET_ADMIN + CAP_BPF) : sudo python3 -m pytest tests/functional"
    for tool in ("ip", "ping", "mount"):
        if not shutil.which(tool):
            return f"outil manquant : {tool}"
    if not LFWALL.exists():
        return f"binaire absent : {LFWALL} (cmake --build build)"
    if not BPF_OBJECT.exists():
        return f"objet BPF absent : {BPF_OBJECT}"
    return None


def pytest_collection_modifyitems(config, items):
    reason = _missing_prereq()
    if reason:
        for item in items:
            item.add_marker(pytest.mark.skip(reason=reason))


def run(*cmd, check=True, **kw):
    return subprocess.run([str(c) for c in cmd], check=check, capture_output=True, text=True, **kw)


@dataclass
class Netns:
    name: str
    procs: list = field(default_factory=list)

    def exec(self, *cmd, check=True, env=None):
        return run("ip", "netns", "exec", self.name, *cmd, check=check, env=env)

    def agent(self, command, **args):
        """Exécute une commande de l'agent et renvoie son résultat JSON."""
        out = self.exec(sys.executable, AGENT, command, json.dumps(args)).stdout
        return json.loads(out.strip().splitlines()[-1])

    def spawn(self, command, **args):
        """Lance une commande longue de l'agent ; attend `ready`."""
        p = subprocess.Popen(
            ["ip", "netns", "exec", self.name, sys.executable, str(AGENT), command, json.dumps(args)],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = p.stdout.readline()
        if '"ready"' not in line:
            p.kill()
            raise RuntimeError(f"agent {command} non prêt : {line!r} {p.stderr.read()!r}")
        self.procs.append(p)
        return p

    def stop_all(self):
        for p in self.procs:
            p.terminate()
            try:
                p.wait(timeout=2)
            except subprocess.TimeoutExpired:
                p.kill()
        self.procs.clear()


@dataclass
class Topology:
    client: Netns
    fw: Netns
    bpffs: Path


@pytest.fixture(scope="session")
def topology(tmp_path_factory):
    tag = os.getpid()
    client, fw = Netns(f"lfwt-c-{tag}"), Netns(f"lfwt-f-{tag}")
    bpffs = tmp_path_factory.mktemp("bpffs")
    try:
        for ns in (client, fw):
            run("ip", "netns", "add", ns.name)
            ns.exec("ip", "link", "set", "lo", "up")
        run("ip", "link", "add", CLIENT_IF, "netns", client.name, "type", "veth", "peer", "name", FW_IF, "netns", fw.name)
        client.exec("ip", "addr", "add", f"{CLIENT4}/24", "dev", CLIENT_IF)
        client.exec("ip", "addr", "add", f"{CLIENT4_ALT}/24", "dev", CLIENT_IF)
        client.exec("ip", "-6", "addr", "add", f"{CLIENT6}/64", "dev", CLIENT_IF, "nodad")
        fw.exec("ip", "addr", "add", f"{FW4}/24", "dev", FW_IF)
        fw.exec("ip", "-6", "addr", "add", f"{FW6}/64", "dev", FW_IF, "nodad")
        for ns, dev in ((client, CLIENT_IF), (fw, FW_IF)):
            ns.exec("ip", "link", "set", dev, "up")
        # Voisins statiques : les tests de règles ne dépendent pas d'ARP/NDP
        # (testés à part, cf. test_arp_passes).
        mac = lambda ns, dev: json.loads(ns.exec("ip", "-j", "link", "show", dev).stdout)[0]["address"]
        cmac, fmac = mac(client, CLIENT_IF), mac(fw, FW_IF)
        for addr in (FW4, FW6):
            client.exec("ip", "neigh", "replace", addr, "lladdr", fmac, "dev", CLIENT_IF, "nud", "permanent")
        for addr in (CLIENT4, CLIENT4_ALT, CLIENT6):
            fw.exec("ip", "neigh", "replace", addr, "lladdr", cmac, "dev", FW_IF, "nud", "permanent")
        run("mount", "-t", "bpf", "bpf", bpffs)
        yield Topology(client, fw, bpffs)
    finally:
        for ns in (client, fw):
            ns.stop_all()
            run("ip", "netns", "del", ns.name, check=False)
        run("umount", bpffs, check=False)


class Lfwall:
    """`lfwall` exécuté dans le netns fw, avec état et maps privés."""

    def __init__(self, topo: Topology, workdir: Path):
        self.topo = topo
        self.workdir = workdir
        self.env = dict(os.environ,
                        LFWALL_STATE_DIR=str(workdir / "state"),
                        LFWALL_PIN_DIR=str(topo.bpffs / f"lfwall-{workdir.name}"),
                        LFWALL_BPF_OBJECT=str(BPF_OBJECT))

    def cli(self, *args, check=True):
        r = self.topo.fw.exec(LFWALL, *args, check=False, env=self.env)
        if check and r.returncode != 0:
            raise AssertionError(f"lfwall {' '.join(map(str, args))} → {r.returncode}\n{r.stdout}{r.stderr}")
        return r

    def load(self, rules, *args, script=None, name="rules", check=True):
        path = self.workdir / f"{name}.fw"
        path.write_text(textwrap.dedent(rules))
        if script is not None:
            (self.workdir / f"{name}.luau").write_text(textwrap.dedent(script))
        return self.cli("load", path, *args, check=check)


@pytest.fixture
def lfw(topology, tmp_path):
    fw = Lfwall(topology, tmp_path)
    yield fw
    fw.cli("unload", "--force", check=False)
    topology.client.stop_all()
    topology.fw.stop_all()


@pytest.fixture
def servers(topology):
    """Lance des serveurs TCP/UDP dans le netns fw : servers(tcp=[22], udp=[53])."""
    def start(tcp=(), udp=()):
        if tcp:
            topology.fw.spawn("tcp_server", ports=list(tcp))
        if udp:
            topology.fw.spawn("udp_server", ports=list(udp))
    return start


@pytest.fixture
def scapy_available():
    try:
        import scapy  # noqa: F401
    except ImportError:
        pytest.skip("scapy non installé (pip install -r tests/functional/requirements.txt)")


def wait_until(pred, timeout=3.0, step=0.1):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if pred():
            return True
        time.sleep(step)
    return pred()
