# AVANCEMENT M5 — durcissement de sécurité d'après `audit.md` (orchestration par worktrees)

Point au : après 2ᵉ rerun sudo fonctionnel (également rouge). Dernier commit main : `8faf75d`.

## 1. Ce qui est terminé et fusionné dans `main` (3e3e5ca → 8faf75d)

Audit → correctif → agent → revue → fusion intégrés :

| Correctif audit | Contenu | Agent livrant | Commits (branche) |
|---|---|---|---|
| PART 6-1 / P6 — build | Release par défaut, FORTIFY 3, canary, CET, RELRO full, `-Wl,-z,ibt/now`, presets release/hardened, porte CTest `test_checksec` | build | `5a313fb`+`cdfe8ac` (sec/build-hardening) |
| S1 (High) | Verdict cache key = (5-tuple, ifindex, hook) ; ABI v7→v8 ; test `test_s1_cache_scope.py` | s1cache | `1eba755`+`c46901a` (sec/s1-verdict-cache) |
| S5/S7/S10 | SHA-256 du `.bpf.o` fail-closed (`--bpf-sha256`, `LFWALL_BPF_SHA256`, `SHASUMS256.txt`) ; unload réservé aux progs possédés ; self-audit sysctl + fragmente auditd | loadertrust | `df503e0` (sec/loader-integrity) |
| S6/S9 | Lecture fd-basée (openat2 + fstat) des configs/scripts + revalidation à chaque refresh ; seccomp deux niveaux (denies `process_vm_*`, `userfaultfd`, `bpf` + allowlist worker) | fssec | `cc941bf` (sec/fs-toctou-seccomp) |
| S3/S8 | reject sur trame VLAN = drop (jamais de réponse forgée) ; fw.log des workers sous GCRA partagé (clé bit 31) | bpfguards | `c716ceb` (sec/reject-vlan-fwlog) |
| S2 (High) | conns fail-closed sous saturation (`return 1` sur échec d'insertion, sans jeton) ; + test jumeau flows | conns | `d36f177` (sec/conns-failclosed) |
| S4 (Medium) | Déploiement atomique : attach-first/swap-second, rollback automatique, courteous fail-injection | deploy | `ec531f1` (sec/deploy-atomic) |
| S13/S11 | `len` borné à la taille L3 réelle (jamais l'entête déclaré) ; fragments non initiaux = défaut nftables documenté | fraglen | `6d78288` (sec/frag-len) |
| PART 4 | Matrice d'attaque A1–A11 (22 tests drv/skb), A7/S3 et A8/S13 et A11/S2 en xfail | attackmatrix→matrix2 | `cf68218` (sec/attack-matrix) |

Merges via `git merge --no-ff` avec messages M5/? — main = `3e3e5ca` puis correctif `8faf75d`.
Remote : `origin/main` à jour + `sec/attack-matrix` réécrite avec force-with-lease (les 4 commits corrompus de la session dégradée ont été supprimés du remote).

Nettoyage : les 9 worktrees+branches `sec/*` supprimés (tous fusionnés à ce moment). Les sessions subagents restent idle (pas d'API de suppression) ; travail absorbé.

Environnement : `.venv` à la racine du projet reconstruit (pytest 9.2.0, scapy 2.8.0) — requis pour les runs fonctionnels.

## 2. Défaillances du run root et correctifs

### Round 1 (101 failed, 4 errors) — ROOT CAUSE identifiée et corrigée

Tous les `lfwall load <tmp>/rules.fw → 1`, exemple E043 :
`E043 — openat2('/tmp/pytest-of-root/pytest-109/test_route_gateway_unresolved_0') : No such f...`

Cause exacte (reproduite hors projet en C) : `files.cpp open_trusted()` ouvrait le
répertoire de base avec `openat2(AT_FDCWD, dir, RESOLVE_IN_ROOT|RESOLVE_NO_MAGICLINKS)`.
**Résolution relative au cwd-as-root** (fs/namei.c) — un **chemin absolu** `/tmp/...`
est recherché sous `<cwd>/tmp/...` → ENOENT systématique, quel que soit l'utilisateur.

Correctif `8faf75d` (src/common/files.cpp) :
- ouverture du répertoire sous `RESOLVE_NO_MAGICLINKS` seul (chemin absolu) ;
- la garantie anti-substitution (ce que IN_ROOT prétendait fournir) est rétablie par
  `readlink(/proc/self/fd/<dirfd>) == canon` (refus fail-closed sur divergence) ;
- l'ouverture du fichier sous dirfd (RESOLVE_BENEATH|NO_MAGICLINKS + realpath) inchangée.

Build + ctest + unitaires verts après correctif.

### Round 2 (100% failed) — SORTIE NON FOURNIE

L'utilisateur a relancé la suite sudo après `8faf75d` : « All failed », **sans coller la
sortie**. Hypothèses actives, non départagées :
- binaire non reconstruit au moment du run (mais ninja indique 172/172 à jour) ;
- échec persistant du **daemon lui-même** au démarrage dans le netns (`lfw` fixture) —
  piste sénior : la lecture du fichier de config par le démon passe désormais par
  `open_trusted(confiance=true)` — vérifier si la fixture écrit les configs dans un
  tmpdir auquel l'utilisateur d'exécution du démon accède et posséde root…, ou si
  `check_dir` rejette un ancêtre (ex. `/tmp/pytest-of-root` propriétaire root 0700
  est OK) ;
- crash séparé de l'agent de test à `agent.py:200` (2 tests S4) — probablement
  consécutif aux échecs de load en amont ;
- seccomp deux-niveaux trop large appliqué au démon lui-même (un syscall retiré du
  chemin load) — piste secondaire ; le traceback E043 exclut Seccomp (would be EPERM).

**Informations à collecter (prochaine étape immédiate) :**
1. Sortie complète d'UN seul test : `sudo env PATH="$PATH" .venv/bin/python -m pytest tests/functional/test_allow_port_and_policy_drop.py -x -v 2>&1 | tail -40`
2. Et le diagnostic daemon : `sudo build/lfwalld --state-dir /tmp/lf-fetch --socket /tmp/lf-fetch.sock &` puis `build/lfwall --socket /tmp/lf-fetch.sock load <un rules.fw de test>` et stderr.
3. Vérifier que le démon est bien le binaire fraîchement construit (`ldd build/lfwalld`, mtime).

## 3. État des agents (10)

build, s1cache, loadertrust, fssec, bpfguards, attackmatrix, matrix2, conns, deploy,
fraglen — tous idle/delivered. Sessions supprimables seulement par le runtime ; rien
n'est en attente d'eux.

## 4. Reste à faire (M5, après le déblocage des runs)

- [ ] Valider la suite fonctionnelle root après `8faf75d` (round 3) — bloquant.
- [ ] Si round 3 rouge : diagnostic dirigé (§ 2.2), correctif ciblé.
- [ ] Perf (P1 routes LPM+LRU, P3 tombstone inspect, P4 pull_data gate) — jalons
      post-feu — cf. audit PART 6 item 11, chacun avec commit before/after benchmark.
- [ ] jalons M5.2 (docs/man/exemples), M5.3 (version 1.0.0 + CHANGELOG), M5.4 (suite
      complète verte + soak) — cf. ROADMAP-1.0.md.
- [ ] Push final `main` (par utilisateur, convention actuelle).

## 5. Leçons d'orchestration (mémo)

1. La suite fonctionnelle = SEUL juge : build+unit non-root passaient déjà au round 1.
   Tout merge M5 doit être suivi d'un run root AVANT déclaration d'intégration.
2. Un agent (« fssec ») a livré des correctifs à并发 d'effets de bord systémiques
   (chemins relatifs via openat2 IN_ROOT, seccomp) — réviser TOUJOURS les diffs
   touchant open/seccomp avant fusion, avec une sonde syscalls isolée quand doute.
3. `RESOLVE_IN_ROOT` + `AT_FDCWD` + chemin absolu = piège documenté ENOENT : ne plus
   jamais combiner ces trois-là sans test noyau-strict en amont.
