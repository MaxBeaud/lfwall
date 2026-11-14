# Porte « budget d'instructions BPF » (audit PART 7, premier point de la
# checklist vérificateur).
#
# bpftool n'est pas requis : le décompte se fait hors ligne sur l'objet compilé
# (build/lfwall.bpf.o) via `llvm-objdump -d`. Pour chaque programme attachable
# (sections autres que .text : xdp, tc, …) on compte :
#   - ses propres instructions,
#   - plus celles de tous les sous-programmes de .text (borne supérieure : le
#     vérificateur compte l'ensemble du graphe d'appels atteignable).
#
# Deux assertions :
#   1. budget : total ≤ 90 % de 1 000 000 d'instructions (limite du
#      vérificateur eBPF, BPF_COMPLEXITY_LIMIT_INSNS) ;
#   2. non-régression : total ≤ base enregistrée ci-dessous. Toute croissance
#      volontaire (nouvelle boucle déroulée, nouveau chemin) doit mettre à jour
#      la base dans le même commit — c'est le « trip-wire » demandé par l'audit
#      (git diff sur le résumé symboles/instructions de lfwall.bpf.o).
#
# Codes de sortie (même convention que tests/checksec.py) :
#   0  = tous les programmes sous le budget et sans régression ;
#   77 = ignorer (objet absent, llvm-objdump absent) ;
#   1  = budget dépassé ou régression, avec un diagnostic par programme.
from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

SKIP_EXIT = 77
FAIL_EXIT = 1

# Budget du vérificateur eBPF (BPF_COMPLEXITY_LIMIT_INSNS) et marge exigée.
VERIFIER_BUDGET = 1_000_000
MAX_RATIO = 0.90
MAX_INSNS = int(VERIFIER_BUDGET * MAX_RATIO)

# Base enregistrée : instructions par programme, sous-programmes inclus.
# Mise à jour volontaire uniquement (voir l'en-tête) :
#   python3 tests/bpf_insn_budget.py build/lfwall.bpf.o --update-baseline
BASELINE: dict[str, int] = {
    "lfw_tc_egress": 12477,
    "lfw_xdp": 12616,
}

# Sous-programmes (section .text) : comptés dans chaque programme appelant.
SUBPROG_SECTION = ".text"

# Sections qui ne contiennent pas de code exécutable par le vérificateur.
NON_PROG_SECTIONS = {".text", ".data", ".maps", ".rodata", ".bss", "license", ""}

LINE_FUNC = re.compile(r"^([0-9a-fA-F]+) <([^>]+)>:\s*$")
LINE_INSN = re.compile(r"^\s+[0-9]+\s*:")
LINE_SECTION = re.compile(r"^Disassembly of section (\S+):\s*$")


def find_objdump() -> str | None:
    """llvm-objdump : variable d'environnement, PATH, puis emplacements usuels."""
    import os

    if env := os.environ.get("LFWALL_LLVM_OBJDUMP"):
        return env if Path(env).is_file() else None
    if found := shutil.which("llvm-objdump"):
        return found
    for candidate in ("/usr/bin/llvm-objdump", "/usr/lib/llvm/bin/llvm-objdump"):
        if Path(candidate).is_file():
            return candidate
    # llvm-objdump-XX (paquets versionnés).
    for path in sorted(Path("/usr/bin").glob("llvm-objdump-*")):
        return str(path)
    return None


def count_instructions(objdump: str, obj: Path) -> dict[str, dict[str, int]]:
    """{section: {fonction: nb_instructions}} — décompte par fonction."""
    proc = subprocess.run([objdump, "-d", str(obj)], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"llvm-objdump -d a échoué : {proc.stderr.strip()}")

    counts: dict[str, dict[str, int]] = {}
    section = ""
    func: str | None = None
    for line in proc.stdout.splitlines():
        if m := LINE_SECTION.match(line):
            section = m.group(1)
            counts.setdefault(section, {})
            func = None
        elif m := LINE_FUNC.match(line):
            func = m.group(2)
            counts.setdefault(section, {})[func] = 0
        elif func is not None and LINE_INSN.match(line):
            counts[section][func] += 1
    return counts


def totals(counts: dict[str, dict[str, int]]) -> dict[str, int]:
    """Instructions par programme, sous-programmes .text inclus."""
    subprogs = sum(counts.get(SUBPROG_SECTION, {}).values())
    out: dict[str, int] = {}
    for section, funcs in counts.items():
        if section in NON_PROG_SECTIONS:
            continue
        for name, own in funcs.items():
            out[name] = own + subprogs
    return out


def render_baseline(values: dict[str, int]) -> str:
    lines = ["BASELINE: dict[str, int] = {"]
    for name in sorted(values):
        lines.append(f'    "{name}": {values[name]},')
    lines.append("}")
    return "\n".join(lines)


def update_baseline(script: Path, values: dict[str, int]) -> None:
    """Réécrit le bloc BASELINE du script (mise à jour volontaire)."""
    text = script.read_text()
    new_block = render_baseline(values)
    pattern = re.compile(r"BASELINE: dict\[str, int\] = \{.*?\n\}", re.DOTALL)
    if not pattern.search(text):
        raise RuntimeError("bloc BASELINE introuvable dans le script")
    script.write_text(pattern.sub(new_block, text, count=1))


def main(argv: list[str]) -> int:
    args = [a for a in argv[1:] if not a.startswith("--")]
    update = "--update-baseline" in argv[1:]
    if not args:
        print("SKIP : aucun objet BPF fourni (build sans -DLFWALL_BUILD_BPF=ON ?)")
        return SKIP_EXIT
    obj = Path(args[0])
    if not obj.is_file():
        print(f"SKIP : objet BPF absent ({obj}) — build sans programme XDP ?")
        return SKIP_EXIT
    objdump = find_objdump()
    if objdump is None:
        print("SKIP : llvm-objdump absent : porte budget d'instructions non exécutable")
        return SKIP_EXIT

    try:
        counts = count_instructions(objdump, obj)
    except RuntimeError as exc:
        print(f"[ÉCHEC] {exc}")
        return FAIL_EXIT

    per_prog = totals(counts)
    if not per_prog:
        print(f"[ÉCHEC] aucun programme BPF reconnu dans {obj} "
              f"(sections : {', '.join(sorted(counts)) or 'aucune'})")
        return FAIL_EXIT

    if update:
        update_baseline(Path(__file__).resolve(), per_prog)
        print(f"Base mise à jour : {render_baseline(per_prog)}")
        return 0

    subprogs = counts.get(SUBPROG_SECTION, {})
    print(f"Objet : {obj} ({objdump})")
    print(f"Sous-programmes .text : "
          f"{', '.join(f'{n}={c}' for n, c in sorted(subprogs.items())) or 'aucun'}")
    print(f"Budget : {MAX_INSNS} instructions par programme "
          f"({int(MAX_RATIO * 100)} % de {VERIFIER_BUDGET})")

    failures: list[str] = []
    for name in sorted(per_prog):
        total = per_prog[name]
        base = BASELINE.get(name)
        pct = 100.0 * total / VERIFIER_BUDGET
        état = "ok"
        if total > MAX_INSNS:
            failures.append(f"[ÉCHEC] {name} : {total} instructions > budget {MAX_INSNS} "
                            f"({pct:.2f} % du vérificateur)")
            état = "BUDGET"
        if base is None:
            failures.append(f"[ÉCHEC] {name} : absent de la base enregistrée "
                            f"(ajouter {total} via --update-baseline)")
            état = "BASE"
        elif total > base:
            failures.append(f"[ÉCHEC] {name} : régression {base} → {total} "
                            f"(+{total - base} instructions ; mettre à jour la base "
                            f"si la croissance est voulue)")
            état = "RÉGRESSION"
        print(f"  {name:<16} {total:>7} insns  {pct:6.2f} %  base {base if base is not None else '—':>7}  {état}")

    if failures:
        print("\n".join(failures))
        print(f"PORTE BUDGET BPF : {len(failures)} problème(s)")
        return FAIL_EXIT
    print("PORTE BUDGET BPF : tous les programmes sous 90 % du budget et sans régression")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
