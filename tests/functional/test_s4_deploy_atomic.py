"""S4 (audit, CWE-362) — déploiement atomique : attach-first, swap-last.

Avant le correctif : `deploy()` bumpait l'époque et basculait `lfw_active`
(game_token 4) AVANT les attachements XDP/TC — fenêtre fail-open (interfaces
nouvellement couvertes par `default drop` laissées au noyau pendant les
syscalls d'attach) et, en cas d'échec d'attach post-bascule, une génération
« à moitié déployée » sans rollback automatique — l'état (state.json) nommait
encore la révision précédente et le slow path refusait ses snapshots.

Le correctif attache d'abord (le programme lisant `lfw_active` par paquet,
attacher d'abord est sûr), puis bascule (bump_epoch + write_active) en
DERNIERS écrits, puis retire les interfaces plus couvertes ; tout échec
pré-bascule restaure l'état exact des attaches, tout échec POST-bascule
déclenche un rollback automatique `switch_to(précédente)`.

L'échec est induit de façon DÉTERMINISTE par la couture de test du chargeur :
la variable d'environnement LFWALL_TEST_FAIL_ATTACH ( Lire loader.cpp :
`test_fail_inject` — démon de production jamais lancé avec cette variable).
    - `egress` : l'attachement egress échoue avant toute modification ;
    - `post_swap` : la passe de retrait post-bascule échoue seulement si elle a
      un retrait effectif à faire (sinon un premier déploiement échouerait).

Exécution (nécessite root, CAP_BPF/NET_ADMIN dans le netns fw) :
    sudo env PATH="$PATH" python3 -m pytest tests/functional/test_s4_deploy_atomic.py -v
"""

import json
import os
import platform
import re
from pathlib import Path

import pytest

from conftest import FW4, FW_IF, FWS_IF, Lfwall

CHAIN = f'ingress on "{FW_IF}"'

_SYS_BPF = {"x86_64": 321, "aarch64": 280, "riscv64": 280}


def _abi_version():
    """LFW_ABI_VERSION lu de src/xdp/abi.h (source de vérité unique)."""
    header = (Path(__file__).resolve().parents[2] / "src" / "xdp" / "abi.h").read_text()
    return int(re.search(r"#define LFW_ABI_VERSION (\d+)", header).group(1))


def _read_epoch(fw):
    """Lit `lfw_epoch[0]` (u32) par bpf(2) — même méthode que test_firewall.py."""
    import ctypes
    import os

    nr = _SYS_BPF.get(platform.machine())
    if nr is None:
        pytest.skip(f"numéro de syscall bpf(2) inconnu pour {platform.machine()}")
    libc = ctypes.CDLL(None, use_errno=True)
    path = ctypes.create_string_buffer(
        os.fsencode(fw.pin_dir / f"v{_abi_version()}" / "lfw_epoch"))
    attr = ctypes.create_string_buffer(128)
    ctypes.c_uint64.from_buffer(attr, 0).value = ctypes.addressof(path)
    fd = libc.syscall(nr, 7, attr, 128)  # BPF_OBJ_GET
    assert fd >= 0, f"BPF_OBJ_GET lfw_epoch : {os.strerror(ctypes.get_errno())}"
    try:
        key, val = ctypes.c_uint32(0), ctypes.c_uint32(0)
        attr = ctypes.create_string_buffer(128)
        ctypes.c_uint32.from_buffer(attr, 0).value = fd
        ctypes.c_uint64.from_buffer(attr, 8).value = ctypes.addressof(key)
        ctypes.c_uint64.from_buffer(attr, 16).value = ctypes.addressof(val)
        rc = libc.syscall(nr, 1, attr, 128)  # BPF_MAP_LOOKUP_ELEM
        assert rc == 0, f"lookup lfw_epoch : {os.strerror(ctypes.get_errno())}"
        return val.value
    finally:
        os.close(fd)


def connects(topology, port, host=FW4, **kw):
    return topology.client.agent("tcp_connect", host=host, port=port, **kw)["ok"]


def xdp_attached(topology, dev):
    out = topology.fw.exec("ip", "-details", "link", "show", "dev", dev).stdout
    return re.search(r"prog/xdp\S*\s+id\s+\d+", out) is not None


def pin_files(fw, topology):
    d = topology.bpffs / f"lfwall-{fw.workdir.name}" / f"v{_abi_version()}"
    return sorted(p.name for p in d.iterdir()) if d.exists() else []


def state_active(fw):
    p = fw.state_dir / "state.json"
    return json.loads(p.read_text())["active"] if p.exists() else None


@pytest.fixture
def lfwf(request, topology, tmp_path, inspect_bin):
    """lfwalld de ce test, avec la couture d'échec S4 paramétrée."""
    fw = Lfwall(topology, tmp_path)
    inject = getattr(request, "param", None)
    if inject is None:
        pytest.skip("le fixture exige un param indirect (LFWALL_TEST_FAIL_ATTACH)")
    fw.env["LFWALL_TEST_FAIL_ATTACH"] = inject
    fw.start(inspect_bin=inspect_bin)
    try:
        yield fw
    finally:
        rep = getattr(request.node, "rep_call", None)
        if rep is not None and rep.failed:
            print(f"--- stderr de lfwalld ({fw.log_path}) ---\n{fw.daemon_log()}")
        fw.stop()


@pytest.mark.parametrize("lfwf", ["egress"], indirect=True)
def test_echec_attach_egress_generation_precedente_toujours_active(lfwf, topology, servers):
    """Échec d'attach pendant le déploiement ⇒ génération précédente
    inchangée (politique appliquée), époque non avancée, état cohérent,
    aucun lien orphelin."""
    servers(tcp=[22, 23])
    lfwf.load(f'{CHAIN} {{ policy drop; rule "ssh" allow tcp dport 22; }}', name="ref")
    assert connects(topology, 22) and not connects(topology, 23)
    e1 = _read_epoch(lfwf)

    # Déploiement faillible : chaîne ingress modifiée + egress requis
    # (l'attachement egress échoue de façon injectée AVANT la bascule).
    r = lfwf.load(f'''
        {CHAIN} {{ policy drop; rule "ssh" allow tcp dport 23; }}
        egress on "{FWS_IF}" {{ policy drop; }}
''', name="casse", check=False)
    assert r.returncode != 0, "l'échec d'attachement egress doit faire échouer le déploiement"

    # Génération précédente toujours active : ancienne politique appliquée.
    assert connects(topology, 22), "la génération précédente doit rester active"
    assert not connects(topology, 23), "la règle refusée (23) ne doit pas se déployer"
    # État cohérent : la révision 1 reste la seule référence.
    st = json.loads(lfwf.cli("status", "--json").stdout)
    assert st["revision"] == 1, f"état toujours sur la révision 1 : {st}"
    assert state_active(lfwf) == 1, "state.json doit toujours nommer la révision 1"
    # Échec pré-bascule : l'époque ne doit PAS avancer (pas d'armement).
    assert _read_epoch(lfwf) == e1, "échec avant bascule : l'époque ne doit pas bouger"
    # Aucun attachement orphelin : ni lien XDP surnuméraire, ni épingle TCX
    # egress (restaurée), et le démon reste bien vivant.
    assert [p for p in pin_files(lfwf, topology) if p.startswith("tcx_egress")] == [], \
        f"épingles TCX egress résiduelles : {pin_files(lfwf, topology)}"
    st_ifs = {i["iface"] for i in st["interfaces"]}
    assert st_ifs == {FW_IF}, f"attachements après échec (ingress conservé, rien de plus) : {st_ifs}"


@pytest.mark.parametrize("lfwf", ["egress"], indirect=True)
def test_echec_premier_deploiement_etat_reste_vierge(lfwf, topology, servers):
    """Premier déploiement échouant pendant les attaches : aucun programme
    attaché, aucune révision enregistrée, state.json absent, époque à zéro
    (l'état ne décrit jamais une génération non active)."""
    servers(tcp=[22])
    r = lfwf.load(f'''
        {CHAIN} {{ policy drop; rule allow tcp dport 22; }}
        egress on "{FWS_IF}" {{ policy drop; }}
''', name="premier", check=False)
    assert r.returncode != 0, "le déploiement doit échouer (attach egress injecté)"
    st = json.loads(lfwf.cli("status", "--json").stdout)
    assert st["revision"] == 0, f"aucune révision ne doit être active : {st}"
    assert state_active(lfwf) is None, "state.json ne doit pas décrire une génération non active"
    assert not (lfwf.state_dir / "revisions").exists() or \
        not list((lfwf.state_dir / "revisions").iterdir()), "aucune révision ne doit être enregistrée"
    # Tout a été restauré : ni prog XDP, ni épingle TCX egress, époque vierge.
    for dev in (FW_IF, FWS_IF):
        assert not xdp_attached(topology, dev), f"prog XDP orphelin sur {dev}"
    assert [p for p in pin_files(lfwf, topology) if p.startswith("tcx_egress")] == [], \
        f"épingles TCX egress résiduelles : {pin_files(lfwf, topology)}"
    assert _read_epoch(lfwf) == 0, "l'époque ne doit pas avoir avancé (jamais de bascule)"
    # Rien filtré : le noyau (pas de programme) laisse passer.
    assert connects(topology, 22)


@pytest.mark.parametrize("lfwf", ["post_swap"], indirect=True)
def test_echec_post_bascule_rollback_automatique(lfwf, topology, servers):
    """Échec post-bascule (retrait d'une interface devenue hors-couverture) ⇒
    rollback automatique switch_to(génération précédente), état cohérent,
    aucun programme orphelin."""
    servers(tcp=[22, 24])
    lfwf.load(f'{CHAIN} {{ policy drop; rule "ssh" allow tcp dport 22; }}', name="ref")
    assert connects(topology, 22) and not connects(topology, 24)
    e1 = _read_epoch(lfwf)

    # La couverture CHANGE d'interface : lfwf0 devient « plus couverte » — la
    # passe de retrait post-bascule a du travail et échoue (injection), alors
    # que la bascule a déjà armé la nouvelle génération.
    r = lfwf.load(f'ingress on "{FWS_IF}" {{ policy drop; rule allow tcp dport 24; }}',
                  name="deplace", check=False)
    assert r.returncode != 0, "l'échec post-bascule doit faire échouer le déploiement"

    # Rollback AUTOMATIQUE : la génération précédente redevient active.
    assert connects(topology, 22), "rollback automatique : la politique précédente doit être ré-armée"
    assert not connects(topology, 24)
    st = json.loads(lfwf.cli("status", "--json").stdout)
    assert st["revision"] == 1, f"révision inchangée après rollback : {st}"
    assert state_active(lfwf) == 1
    assert _read_epoch(lfwf) > e1, "bascule + rollback : l'époque doit avancer (cache de verdicts)"
    # Log français précis de l'opérateur.
    assert "rollback automatique" in lfwf.daemon_log(), lfwf.daemon_log()
    # Pas de prog orphelin : lfwf1 (attaché en cours de déploiement raté) est
    # restauré (détaché) ; lfwf0 garde son programme (déploiement précédent).
    assert not xdp_attached(topology, FWS_IF), "prog XDP orphelin sur lfwf1"
    assert xdp_attached(topology, FW_IF), "le prog de la génération précédente reste attaché"
    st_ifs = {i["iface"] for i in st["interfaces"]}
    assert st_ifs == {FW_IF}, f"interfaces attachées après rollback : {st_ifs}"
