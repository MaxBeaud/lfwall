"""Tests fonctionnels lfwall : vrai noyau, vrais paquets.

Topologie (créée une fois par session) :

    netns client                 netns fw (lfwall chargé ici)          netns srv
    lfwc0 10.77.0.1/24  ◄─veth─► lfwf0 10.77.0.2/24   ← XDP ingress
          10.77.0.50 (secondaire)      lfwf1 10.78.0.1/24   ← XDP ingress (M2)
          fd77::1/64                   fd77::2/64    lfwf1 ◄─veth─► lfws0 10.78.0.2/24
                                                     fd78::1        fd78::2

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
import re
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
SRV_IF, FWS_IF = "lfws0", "lfwf1"
SRV4, FWS4 = "10.78.0.2", "10.78.0.1"
SRV6, FWS6 = "fd78::2", "fd78::1"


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
    srv: Netns
    bpffs: Path
    # MAC par interface (lfwc0/lfwf0/lfws0/lfwf1). Un paquet scapy qui doit
    # être TRANSFÉRÉ par la pile noyau (repli M2 : XDP_PASS → ip_forward)
    # doit viser la MAC du pare-feu : ip_forward ne transfère que les trames
    # reçues PACKET_HOST (dst unicast) — dst ff:ff:ff:ff:ff:ff ⇒ drop.
    macs: dict = field(default_factory=dict)


@pytest.fixture(scope="session")
def topology(tmp_path_factory):
    tag = os.getpid()
    client, fw, srv = Netns(f"lfwt-c-{tag}"), Netns(f"lfwt-f-{tag}"), Netns(f"lfwt-s-{tag}")
    bpffs = tmp_path_factory.mktemp("bpffs")
    try:
        for ns in (client, fw, srv):
            run("ip", "netns", "add", ns.name)
            ns.exec("ip", "link", "set", "lo", "up")
        run("ip", "link", "add", CLIENT_IF, "netns", client.name, "type", "veth", "peer", "name", FW_IF, "netns", fw.name)
        # Second lien du pare-feu (M2) : l'hôte routé derrière lfwf1.
        run("ip", "link", "add", SRV_IF, "netns", srv.name, "type", "veth", "peer", "name", FWS_IF, "netns", fw.name)
        client.exec("ip", "addr", "add", f"{CLIENT4}/24", "dev", CLIENT_IF)
        client.exec("ip", "addr", "add", f"{CLIENT4_ALT}/24", "dev", CLIENT_IF)
        client.exec("ip", "-6", "addr", "add", f"{CLIENT6}/64", "dev", CLIENT_IF, "nodad")
        fw.exec("ip", "addr", "add", f"{FW4}/24", "dev", FW_IF)
        fw.exec("ip", "-6", "addr", "add", f"{FW6}/64", "dev", FW_IF, "nodad")
        fw.exec("ip", "addr", "add", f"{FWS4}/24", "dev", FWS_IF)
        fw.exec("ip", "-6", "addr", "add", f"{FWS6}/64", "dev", FWS_IF, "nodad")
        srv.exec("ip", "addr", "add", f"{SRV4}/24", "dev", SRV_IF)
        srv.exec("ip", "-6", "addr", "add", f"{SRV6}/64", "dev", SRV_IF, "nodad")
        for ns, dev in ((client, CLIENT_IF), (fw, FW_IF), (fw, FWS_IF), (srv, SRV_IF)):
            ns.exec("ip", "link", "set", dev, "up")
            # Offloads VLAN désactivés : veth annonce rx-vlan-offload et le noyau
            # peut absorber un tag 802.1Q dans skb->vlan_tci AVANT que le
            # programme XDP ne voie la trame (le matcher `vlan` deviendrait
            # aveugle aux tags CTAG ; test_qinq passe car veth n'a pas d'offload
            # 802.1ad, seul le tag externe est concerné… et le noyau retire
            # l'étiquette restante après XDP, côté socket). check=False : sur un
            # noyau sans le drapeau, ethtool échoue et la trame reste intacte.
            ns.exec("ethtool", "-K", dev, "rxvlan", "off", "txvlan", "off", check=False)
        # Voisins statiques : les tests de règles ne dépendent pas d'ARP/NDP
        # (testés à part, cf. test_arp_passes).
        mac = lambda ns, dev: json.loads(ns.exec("ip", "-j", "link", "show", dev).stdout)[0]["address"]
        cmac, fmac = mac(client, CLIENT_IF), mac(fw, FW_IF)
        smac, fsmac = mac(srv, SRV_IF), mac(fw, FWS_IF)
        for addr in (FW4, FW6):
            client.exec("ip", "neigh", "replace", addr, "lladdr", fmac, "dev", CLIENT_IF, "nud", "permanent")
        for addr in (CLIENT4, CLIENT4_ALT, CLIENT6):
            fw.exec("ip", "neigh", "replace", addr, "lladdr", cmac, "dev", FW_IF, "nud", "permanent")
        for addr in (SRV4, SRV6):
            fw.exec("ip", "neigh", "replace", addr, "lladdr", smac, "dev", FWS_IF, "nud", "permanent")
        for addr in (FWS4, FWS6):
            srv.exec("ip", "neigh", "replace", addr, "lladdr", fsmac, "dev", SRV_IF, "nud", "permanent")
        # Routes vers le réseau routé (M2) : le transfert lui-même est validé
        # par les tests (XDP vs noyau, ip_forward).
        client.exec("ip", "route", "replace", "10.78.0.0/24", "via", FW4, "dev", CLIENT_IF)
        client.exec("ip", "-6", "route", "replace", "fd78::/64", "via", FW6, "dev", CLIENT_IF)
        srv.exec("ip", "route", "replace", "10.77.0.0/24", "via", FWS4, "dev", SRV_IF)
        srv.exec("ip", "-6", "route", "replace", "fd77::/64", "via", FWS6, "dev", SRV_IF)
        # Anti-usurpation (rp_filter) désactivé ; le transfert est ACTIVÉ : ce
        # noyau est un routeur, `bpf_fib_lookup` renvoie FWD_DISABLED sinon.
        # Les tests prouvent que lfwall garde la décision (drop ⇒ pas de
        # transfert même avec ip_forward=1).
        for v in ("all", "default"):
            fw.exec("sysctl", "-w", f"net.ipv4.conf.{v}.rp_filter=0", check=False)
        fw.exec("sysctl", "-w", "net.ipv4.ip_forward=1")
        fw.exec("sysctl", "-w", "net.ipv6.conf.all.forwarding=1")
        run("mount", "-t", "bpf", "bpf", bpffs)
        yield Topology(client, fw, srv, bpffs,
                       {CLIENT_IF: cmac, FW_IF: fmac, SRV_IF: smac, FWS_IF: fsmac})
    finally:
        for ns in (client, fw, srv):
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

    def _clear_orphan_xdp(self):
        """Défense contre la fuite d'attachement (revue du 2026-11-10) : un
        lfwalld mort avant son unload laisse un prog XDP attaché que le
        démon suivant ne reconnaît pas (is_ours lit un état frais). Détachement
        escaladé : épingles bpffs de CE démon purgées d'abord (un bpf_link
        épinglé maintient l'attachement sans aucun fd ouvert), puis
        détachements ip en mode natif et générique. Lève seulement si un
        prog résiste après tout cela — hériter d'un filtre fantôme fausserait
        tous les tests suivants."""
        for dev in (FW_IF, FWS_IF):
            before = self.topo.fw.exec("ip", "-details", "link", "show", "dev",
                                       dev, check=False)
            if "prog/xdp" not in before.stdout:
                continue
            orphan_id = re.search(r"prog/xdp\S*\s+id\s+(\d+)", before.stdout)
            print(f"lfw : prog XDP orphelin sur {dev} "
                  f"(id {orphan_id.group(1) if orphan_id else '?'}) — détachement")
            # Purge de TOUTES les épingles lfwall de la bpffs de session : un
            # bpf_link épinglé par un démon mort ne meurt jamais tout seul et
            # maintient l'attachement — rmtree seul ne suffit pas, on détache
            # aussi par ip/bpftool au cas où le pin ne couvre pas le slot.
            for p in self.topo.bpffs.glob("lfwall-*"):
                shutil.rmtree(p, ignore_errors=True)
            self.topo.fw.exec("bpftool", "net", "detach", "xdp", "dev", dev,
                              check=False)
            self.topo.fw.exec("ip", "link", "set", "dev", dev, "xdp", "off",
                              check=False)
            self.topo.fw.exec("ip", "link", "set", "dev", dev, "xdpgeneric",
                              "off", check=False)
            self.topo.fw.exec("ip", "link", "set", "dev", dev, "xdpdrv", "off",
                              check=False)
            after = self.topo.fw.exec("ip", "-details", "link", "show", "dev",
                                      dev, check=False)
            if "prog/xdp" in after.stdout:
                raise RuntimeError(
                    f"prog XDP orphelin insoluble sur {dev} "
                    f"(id {orphan_id.group(1) if orphan_id else '?'}) — nettoyez "
                    f"à la main (`bpftool net detach xdp dev {dev}`) avant de relancer")

    def start(self, user="nobody", inspect_bin=None):
        self._clear_orphan_xdp()
        os.makedirs(self._sockdir, exist_ok=True)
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
        else:
            # Sans inspection demandée : slow path coupé EXPLICITEMENT. Le
            # défaut de --inspect-bin (slowpath.cpp default_inspect_bin) lit
            # LFWALL_INSPECT_BIN, hérité de l'environnement du runner via
            # os.environ : sans cet override, un redémarrage sans arguments
            # activerait l'inspection sans --user, et la porte H1 de lfwalld
            # refuserait de démarrer en root (« --user requis en tant que
            # root avec l'inspection activée »).
            cmd += ["--inspect-bin", ""]
        self.daemon = self.topo.fw.popen(
            *cmd, stdout=self._log, stderr=self._log,
            env=dict(os.environ, **self.env))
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

    def cleanup(self):
        self.stop()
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
        rep = getattr(request.node, "rep_call", None)
        if rep is not None and rep.failed:
            # Diagnostic AVANT l'arrêt du démon : compteurs par règle mesurés
            # dans le noyau — compteur > 0 ⇔ le programme a matché le paquet.
            r = fw.cli("stats", "--json", check=False)
            if r.returncode == 0:
                print(f"--- stats au moment de l'échec ---\n{r.stdout}")
            # État des attaches XDP/TC par interface : un ifindex attaché sans
            # être couvert par une chaîne (ou l'inverse) y est visible direct.
            for dev in (FW_IF, FWS_IF, "lo"):
                d = topology.fw.exec("ip", "-details", "link", "show", "dev", dev, check=False)
                print(f"--- lien {dev} (rc={d.returncode}) ---\n{d.stdout}{d.stderr}")
        fw.cleanup()
        if rep is not None and rep.failed:
            print(f"--- stderr de lfwalld ({fw.log_path}) ---\n{fw.daemon_log()}")
        topology.client.stop_all()
        topology.fw.stop_all()


@pytest.fixture
def servers(topology):
    """Lance des serveurs TCP/UDP dans le netns fw : servers(tcp=[22], udp=[53]).

    The processes are stopped at test teardown. `topology` is session-scoped, so
    a listener left alive leaks into every later test of the same xdist worker:
    a stray server on :22 turns the kernel RST that test_s1_cache_scope expects
    into a SYN-ACK, and the next `servers(tcp=[22])` would fail to bind.
    """
    started = []

    def start(tcp=(), udp=()):
        if tcp:
            started.append(topology.fw.spawn("tcp_server", ports=list(tcp)))
        if udp:
            started.append(topology.fw.spawn("udp_server", ports=list(udp)))

    yield start

    for p in started:
        p.terminate()
        try:
            p.wait(timeout=2)
        except subprocess.TimeoutExpired:
            p.kill()
        if p in topology.fw.procs:
            topology.fw.procs.remove(p)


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
