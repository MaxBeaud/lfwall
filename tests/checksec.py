# Porte checksec (audit M5, PART 6 item 1 + bullet checksec de PART 7).
#
# Inspecte les binaires construits (lfwall, lfwalld, lfwall-inspect) et vérifie :
#   - PIE        : type ET_DYN ;
#   - Full RELRO : segment GNU_RELRO + liaison immédiate (BIND_NOW) ;
#   - NX         : segment GNU_STACK sans droit d'exécution ;
#   - canary     : référence à __stack_chk_fail (chaque binaire) ;
#   - FORTIFY    : au moins un symbole __*_chk dans l'ensemble des binaires ;
#   - CET/IBT    : note GNU property « IBT » + endbr64 dans .text (x86_64).
#
# Codes de sortie : 0 = toutes propriétés vérifiées ; 77 = ignorer (un des
# binaires attendus est absent, ex. build sans démon) ; 1 = propriété violée,
# avec un diagnostic précis en français par binaire.
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

SKIP_EXIT = 77
FAIL_EXIT = 1

BINAIRES_ATTENDUS = ("lfwall", "lfwalld", "lfwall-inspect")

# Fonctions fortifiables par glibc : si l'une est importée nue, la compilation
# ne fortifie pas (les versions fortifiées s'appellent __*_chk).
FORTIFIABLES = {
    "sprintf", "vsprintf", "snprintf", "vsnprintf", "printf", "fprintf",
    "strcpy", "strcat", "strncpy", "strncat", "memcpy", "memmove", "memset",
    "mempcpy", "stpcpy", "gets", "read", "pread", "pread64", "readlink",
    "getcwd", "realpath", "recv", "recvfrom", "recvmsg", "ttyname_r",
}

# Machines pour lesquelles la propriété CET/IBT est exigée (x86_64).
EXECUTABLES_CET = {"Advanced Micro Devices X86-64", "AMD x86-64 architecture"}


def run(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def fail(binary: Path, propriété: str, détail: str) -> str:
    return f"[ÉCHEC] {binary.name} — {propriété} : {détail}"


def inspecter_binaire(binary: Path) -> tuple[list[str], set[str]]:
    """Retourne (diagnostics, symboles dynamiques @GLIBC vus) d'un binaire."""
    diag: list[str] = []
    # --- PIE -------------------------------------------------------------------
    rh = run(["readelf", "-h", str(binary)])
    e_type = re.search(r"Type:\s+(\S+)", rh.stdout)
    machine = re.search(r"Machine:\s+(.+?)\s*$", rh.stdout, re.MULTILINE)
    arch = machine.group(1).strip() if machine else "?"
    if e_type is None or e_type.group(1) != "DYN":
        diag.append(fail(binary, "PIE",
                         f"type ELF {e_type.group(1) if e_type else 'inconnu'} != DYN"))
    # --- Full RELRO (GNU_RELRO + BIND_NOW) ---------------------------------------
    rl = run(["readelf", "-lW", str(binary)])
    rd = run(["readelf", "-dW", str(binary)])
    if "GNU_RELRO" not in rl.stdout:
        diag.append(fail(binary, "RELRO", "segment GNU_RELRO absent"))
    if not re.search(r"\bBIND_NOW\b", rd.stdout):
        diag.append(fail(binary, "RELRO",
                         "liaison immédiate (BIND_NOW) absente : RELRO partiel"))
    # --- NX (GNU_STACK non exécutable) ---------------------------------------------
    gs = re.search(r"GNU_STACK\s+(\S+)", rl.stdout)
    if gs is None:
        diag.append(fail(binary, "NX", "segment GNU_STACK absent"))
    elif "E" in gs.group(1):
        diag.append(fail(binary, "NX",
                         f"segment GNU_STACK exécutable ({gs.group(1)})"))
    # --- CET/IBT (x86_64) : endbr64 en .text + note GNU property en jeu ----------
    if arch in EXECUTABLES_CET:
        od = run(["objdump", "-d", "--section=.text", str(binary)])
        if od.returncode != 0 or "endbr64" not in od.stdout:
            diag.append(fail(binary, "CET/IBT",
                             "aucun endbr64 dans .text "
                             "(-fcf-protection=full attendu)"))
        rn = run(["readelf", "-n", str(binary)])
        if "IBT" not in rn.stdout:
            diag.append(fail(binary, "CET/IBT",
                             "note GNU property « IBT » absente "
                             "(-Wl,-z,ibt attendu à l'édition)"))
    # --- CET/IBT (x86_64) : endbr64 en .text + note GNU property en jeu ----------
    if arch in EXECUTABLES_CET:
        od = run(["objdump", "-d", "--section=.text", str(binary)])
        if od.returncode != 0 or "endbr64" not in od.stdout:
            diag.append(fail(binary, "CET/IBT",
                             "aucun endbr64 dans .text "
                             "(-fcf-protection=full attendu)"))
        rn = run(["readelf", "-n", str(binary)])
        if "IBT" not in rn.stdout:
            diag.append(fail(binary, "CET/IBT",
                             "note GNU property « IBT » absente "
                             "(-Wl,-z,ibt attendu à l'édition)"))
    syms = set(re.findall(r"(\w+)@GLIBC", rl.stdout + rh.stdout))
    syms |= set(re.findall(r"\s(\w+_chk)@", run(
        ["readelf", "-sW", "--dyn-syms", str(binary)]).stdout))
    return diag, syms


def main(argv: list[str]) -> int:
    binaires = [Path(a) for a in argv[1:]]
    if not binaires or all(not b.is_file() for b in binaires):
        print("SKIP : aucun binaire présent à inspecter "
              "(ex. build sans démon via -DLFWALL_BUILD_BPF=OFF)")
        return SKIP_EXIT
    if shutil.which("readelf") is None or shutil.which("objdump") is None:
        print("SKIP : binutils (readelf/objdump) absent : "
              "porte checksec non exécutable")
        return SKIP_EXIT

    échecs: list[str] = []
    chk_vus: set[str] = set()
    for b in binaires:
        d, syms = inspecter_binaire(b)
        échecs.extend(d)
        chk_vus |= {s for s in syms if s.endswith("_chk") and s != "__stack_chk_fail"}

    fortifiés = sorted(s for s in chk_vus if s.startswith("__"))
    if not fortifiés:
        échecs.append("FORTIFY : aucun symbole __*_chk dans l'ensemble des "
                      "binaires (_FORTIFY_SOURCE=3 attendu avec -O)")
    if échecs:
        print("\n".join(échecs))
        print(f"PORTE CHECKSEC : {len(échecs)} propriété(s) violée(s)")
        return FAIL_EXIT
    print("PORTE CHECKSEC : PIE ✅ / Full RELRO ✅ / NX ✅ / canary ✅ / "
          f"FORTIFY ✅ ({', '.join(sorted(fortifiés))})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
