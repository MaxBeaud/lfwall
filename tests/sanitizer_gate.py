# Porte sanitizers (audit PART 7 : « ASan/UBSan + -stdlib=hardened matrix »).
#
# Exécute la suite unitaire (lfwall_tests) d'un build instrumenté
# (-fsanitize=address,undefined -fno-sanitize-recover=all) et échoue sur tout
# rapport ASan/UBSan. Le binaire est cherché parmi les chemins fournis par
# CMake : le build courant d'abord, puis les builds des presets `sanitize` et
# `sanitize-hardened` (build-sanitize/, build-sanitize-hardened/).
#
# La porte n'est pas contournable : si un binaire est trouvé mais n'est pas
# instrumenté (pas de __asan_init), c'est un échec — sinon un build Release
# ferait passer la porte sans rien vérifier.
#
# Codes de sortie (même convention que tests/checksec.py) :
#   0  = suite unitaire verte sous sanitizers ;
#   77 = ignorer (aucun build instrumenté présent) ;
#   1  = rapport ASan/UBSan, binaire non instrumenté, ou suite en échec.
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

SKIP_EXIT = 77
FAIL_EXIT = 1

# Options d'exécution : tout rapport est fatal (abort_on_error) et les fuites
# sont des erreurs (le démon et les workers ne doivent rien laisser fuir).
ASAN_OPTIONS = ":".join([
    "detect_leaks=1",
    "abort_on_error=1",
    "strict_string_checks=1",
    "check_initialization_order=1",
    "detect_stack_use_after_return=1",
    "print_stacktrace=1",
])
UBSAN_OPTIONS = ":".join([
    "print_stacktrace=1",
    "halt_on_error=1",
])

# Symboles témoins de l'instrumentation (statiques : nm, sinon readelf).
ASAN_SYMBOL = "__asan_init"
UBSAN_SYMBOL = "__ubsan_handle_add_overflow"

TIMEOUT_S = 600


def has_symbol(binary: Path, symbol: str) -> bool:
    """Vrai si le binaire référence `symbol` (instrumentation présente)."""
    for cmd in (["nm", "-a", str(binary)], ["readelf", "-sW", str(binary)]):
        if shutil.which(cmd[0]) is None:
            continue
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode == 0 and symbol in proc.stdout:
            return True
    return False


def main(argv: list[str]) -> int:
    candidates = [Path(a) for a in argv[1:]]
    existing = [c for c in candidates if c.is_file()]
    if not existing:
        print("SKIP : aucun build instrumenté trouvé "
              "(cmake --preset sanitize && cmake --build --preset sanitize)")
        return SKIP_EXIT

    instrumented = [c for c in existing if has_symbol(c, ASAN_SYMBOL)]
    if not instrumented:
        print("[ÉCHEC] binaire(s) trouvé(s) mais non instrumenté(s) : "
              f"{', '.join(str(c) for c in existing)}")
        print("        attendu : __asan_init (build avec -DLFWALL_SANITIZE=ON)")
        return FAIL_EXIT

    binary = instrumented[0]
    if not has_symbol(binary, UBSAN_SYMBOL):
        print(f"[ÉCHEC] {binary} : UBSan absent (__ubsan_handle_* introuvable)")
        return FAIL_EXIT

    env = dict(os.environ)
    env["ASAN_OPTIONS"] = ASAN_OPTIONS
    env["UBSAN_OPTIONS"] = UBSAN_OPTIONS
    # Les tests qui exigent root sont déjà ignorés par la suite elle-même.
    print(f"Exécution de {binary} sous ASan+UBSan")
    print(f"  ASAN_OPTIONS={ASAN_OPTIONS}")
    print(f"  UBSAN_OPTIONS={UBSAN_OPTIONS}")
    try:
        proc = subprocess.run([str(binary)], capture_output=True, text=True,
                              env=env, timeout=TIMEOUT_S, check=False)
    except subprocess.TimeoutExpired:
        print(f"[ÉCHEC] suite unitaire interrompue après {TIMEOUT_S} s")
        return FAIL_EXIT

    sortie = proc.stdout + proc.stderr
    rapports = [l for l in sortie.splitlines()
                if re.search(r"(ERROR: AddressSanitizer|runtime error:|LeakSanitizer|"
                             r"SUMMARY: (Address|UndefinedBehavior)Sanitizer)", l)]
    if proc.returncode != 0 or rapports:
        print("\n".join(rapports[:40]) or "(aucun rapport explicite)")
        print(f"[ÉCHEC] suite unitaire sous sanitizers : code {proc.returncode}")
        # Les 40 dernières lignes aident à situer l'échec.
        print("--- fin de sortie ---")
        print("\n".join(sortie.splitlines()[-40:]))
        return FAIL_EXIT

    print("PORTE SANITIZERS : suite unitaire verte sous ASan+UBSan "
          "(aucune fuite, aucune UB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
