"""Tests fonctionnels lfwall : vrai noyau, vrais paquets.

Topologie (créée une fois par session) :

    netns client                 netns fw (lfwall chargé ici)
    lfwc0 10.77.0.1/24  ◄─veth─► lfwf0 10.77.0.2/24   ← XDP ingress
          10.77.0.50 (secondaire)
          fd77::1/64                   fd77::2/64

Chaque test lance son propre `lfwalld` dans le netns fw (état, maps épinglées
et socket privés : rien ne touche /sys/fs/bpf/lfwall, /var/lib/lfwall ni
/run/lfwall.sock), écrit un `rules.fw`, le charge avec `lfwall load` (client
mince du démon via LFWALL_SOCKET), puis génère du trafic depuis le netns client.

Exige root (CAP_NET_ADMIN + CAP_BPF) ; sinon toute la suite est ignorée.

    sudo env PATH="$PATH" python3 -m pytest tests/functional -v

Variables : LFWALL_BIN (défaut build/lfwall), LFWALLD_BIN (défaut
build/lfwalld), LFWALL_BPF_OBJECT (défaut build/lfwall.bpf.o).
"""

import json
import os
import shutil
import subprocess
import sys
import socket as socketlib
import tempfile
import textwrap
import time
from dataclasses import dataclass, field
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
AGENT = Path(__file__).with_name("agent.py")
LFWALL = Path(os.environ.get("LFWALL_BIN", ROOT / "build" / "lfwall"))
DAEMON = Path(os.environ.get("LFWALLD_BIN", ROOT / "build" / "lfwalld"))
BPF_OBJECT = Path(os.environ.get("LFWALL_BPF_OBJECT", ROOT / "build" / "lfwall.bpf.o"))
INSPECT_BIN = Path(os.environ.get("LFWALL_INSPECT_BIN", ROOT / "build" / "lfwall-inspect"))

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
    if not DAEMON.exists():
        return f"démon absent : {DAEMON} (cmake --build build)"
    if not BPF_OBJECT.exists():
        return f"objet BPF absent : {BPF_OBJECT}"
    if not INSPECT_BIN.exists():
        return f"binaire d'inspection absent : {INSPECT_BIN} (cmake --build build)"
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

    def popen(self, *cmd, **kw):
        """Lance une commande longue dans le netns (`ip netns exec` exec la cible :
        le pid du Popen est celui de la commande)."""
        return subprocess.Popen(["ip", "netns", "exec", self.name, *[str(c) for c in cmd]], **kw)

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


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    setattr(item, f"rep_{rep.when}", rep)


class Lfwall:
    """`lfwall` (client mince) exécuté dans le netns fw, adossé à un `lfwalld`
    par test, avec état, maps épinglées et socket privés."""

    def __init__(self, topo: Topology, workdir: Path):
        self.topo = topo
        self.workdir = workdir
        self.state_dir = workdir / "state"
        self.pin_dir = topo.bpffs / f"lfwall-{workdir.name}"
        # Chemin de socket Unix limité à ~108 octets : tmp_path peut être long
        # (nom du test) → répertoire dédié et court sous /tmp.
        self._sockdir = Path(tempfile.mkdtemp(prefix="lfw-"))
        self.socket = self._sockdir / "s"
        self.log_path = workdir / "lfwalld.stderr"
        self.env = dict(os.environ, LFWALL_SOCKET=str(self.socket))
        self.daemon = None
        self._log = None

    def daemon_log(self):
        try:
            return self.log_path.read_text()
        except OSError:
            return ""

    def start(self, user="nobody", inspect_bin=None):
        self._log = open(self.log_path, "w")
        cmd = [DAEMON, "--state-dir", self.state_dir, "--pin-dir", self.pin_dir,
               "--bpf-object", BPF_OBJECT, "--socket", self.socket]
        if inspect_bin:
            # Slow path actif : workers d'inspection Luau, setuid vers `user`.
            # Le binaire est copié dans un répertoire traversable par tous :
            # un worker cap-réduit (pas de CAP_DAC_*) ne peut pas traverser un
            # home en 700 ; en production il est installé sur un chemin 755.
            cmd += ["--inspect-bin", str(inspect_bin)]
            if user:
                cmd += ["--user", user]
        self.daemon = self.topo.fw.popen(
            *cmd, stdout=self._log, stderr=self._log)
        deadline = time.time() + 5.0
        while time.time() < deadline:
            if self.daemon.poll() is not None:
                break
            s = socketlib.socket(socketlib.AF_UNIX, socketlib.SOCK_STREAM)
            try:
                s.connect(str(self.socket))
                return
            except OSError:
                time.sleep(0.05)
            finally:
                s.close()
        rc = self.daemon.poll()
        self.stop(unload=False)
        raise RuntimeError(f"lfwalld n'est pas prêt sur {self.socket} "
                           f"(code {rc})\n--- stderr du démon ---\n{self.daemon_log()}")

    def stop(self, unload=True):
        if unload and self.daemon and self.daemon.poll() is None:
            self.cli("unload", "--force", check=False)
        if self.daemon:
            if self.daemon.poll() is None:
                self.daemon.terminate()
                try:
                    self.daemon.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.daemon.kill()
                    self.daemon.wait()
            self.daemon = None
        if self._log:
            self._log.close()
            self._log = None
        shutil.rmtree(self._sockdir, ignore_errors=True)

    def cli(self, *args, check=True):
        r = self.topo.fw.exec(LFWALL, *args, check=False, env=self.env)
        if check and r.returncode != 0:
            raise AssertionError(f"lfwall {' '.join(map(str, args))} → {r.returncode}\n{r.stdout}{r.stderr}"
                                 f"\n--- stderr du démon ---\n{self.daemon_log()}")
        return r

    def load(self, rules, *args, script=None, name="rules", check=True):
        path = self.workdir / f"{name}.fw"
        path.write_text(textwrap.dedent(rules))
        if script is not None:
            (self.workdir / f"{name}.luau").write_text(textwrap.dedent(script))
        return self.cli("load", path, *args, check=check)


@pytest.fixture(scope="session")
def inspect_bin():
    """lfwall-inspect copié sous /tmp en 755 : un worker d'inspection
    cap-réduit (ni CAP_DAC_SEARCH ni CAP_DAC_OVERRIDE) ne peut ni traverser
    le home du développeur (0700) ni exécuter depuis le répertoire de build."""
    d = Path(tempfile.mkdtemp(prefix="lfw-inspect-bin-"))
    os.chmod(d, 0o755)
    dst = d / "lfwall-inspect"
    shutil.copy2(INSPECT_BIN, dst)
    os.chmod(dst, 0o755)
    yield dst
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def lfw(request, topology, tmp_path, inspect_bin):
    fw = Lfwall(topology, tmp_path)
    fw.start(inspect_bin=inspect_bin)
    try:
        yield fw
    finally:
        fw.stop()
        rep = getattr(request.node, "rep_call", None)
        if rep is not None and rep.failed:
            print(f"--- stderr de lfwalld ({fw.log_path}) ---\n{fw.daemon_log()}")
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
