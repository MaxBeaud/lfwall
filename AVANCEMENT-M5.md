# AVANCEMENT M5 — durcissement de sécurité d'après `audit.md` (orchestration par worktrees)

Point au : HEAD `59e8e81` (`main` = `origin/main`), **suite fonctionnelle verte :
105 passed**. Les findings S1–S13 de `audit.md` sont tous clos (détail et
mécanisme de clôture : `ROADMAP-1.0.md` M5.1 ; posture normative : SPEC 9.1/D21).

## 1. Ce qui est terminé et fusionné dans `main` (3e3e5ca → 59e8e81)

Audit → correctif → agent → revue → fusion intégrés :

| Correctif audit | Contenu | Agent livrant | Commits (branche) |
|---|---|---|---|
| PART 6-1 / P6 — build | Release par défaut, FORTIFY 3, canary, CET, RELRO full, `-Wl,-z,ibt/now`, presets release/hardened, porte CTest `test_checksec` | build | `5a313fb`+`cdfe8ac` (sec/build-hardening) |
| S1 (High) | Verdict cache key = (5-tuple, ifindex, hook) ; ABI v7→v8 ; test `test_s1_cache_scope.py` | s1cache | `1eba755`+`c46901a` (sec/s1-verdict-cache) |
| S5/S7/S10 | SHA-256 du `.bpf.o` fail-closed (`--bpf-sha256`, `LFWALL_BPF_SHA256`, `SHASUMS256.txt`) ; unload réservé aux progs possédés ; self-audit sysctl + fragment auditd | loadertrust | `df503e0` (sec/loader-integrity) |
| S6/S9 | Lecture fd-basée (openat2 + fstat) des configs/scripts + revalidation à chaque refresh ; seccomp deux niveaux (denies `process_vm_*`, `userfaultfd`, `bpf` + allowlist worker) | fssec | `cc941bf` (sec/fs-toctou-seccomp) |
| S3/S8 | reject sur trame VLAN = drop (jamais de réponse forgée) ; fw.log des workers sous GCRA partagé (clé bit 31) | bpfguards | `c716ceb` (sec/reject-vlan-fwlog) |
| S2 (High) | conns fail-closed sous saturation (`return 1` sur échec d'insertion, sans jeton) ; + test jumeau flows | conns | `d36f177` (sec/conns-failclosed) |
| S4 (Medium) | Déploiement atomique : attach-first / swap-last, rollback automatique, injection d'échec dédiée (`LFWALL_TEST_FAIL_ATTACH`) | deploy | `ec531f1` (sec/deploy-atomic) |
| S13/S11 | `len` borné à la taille L3 réelle (jamais l'entête déclaré) ; fragments non initiaux = défaut nftables documenté | fraglen | `6d78288` (sec/frag-len) |
| PART 4 | Matrice d'attaque A1–A11 (22 tests drv/skb), A7/S3 et A8/S13 et A11/S2 en xfail | attackmatrix→matrix2 | `cf68218` (sec/attack-matrix) |

Merges via `git merge --no-ff` avec messages M5/? — `main` = `3e3e5ca` → correctif `8faf75d` → `59e8e81` (les 10 commits suivants sont des correctifs de **tests** et de documentation, cf. § 2).
Remote : `origin/main` à jour à `59e8e81` + `sec/attack-matrix` réécrite avec force-with-lease (les 4 commits corrompus de la session dégradée ont été supprimés du remote).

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

### Round 2 (100% failed) — ROOT CAUSE établi (sortie collectée)

Sortie E043 observée : les DEUX chemins imprimés sont identiques
(« /tmp/pytest-of-root/pytest-111/test_allow_learned_via_client_0 ») et pourtant
la vérification refuse. Cause : dans `files.cpp`, la vérification realpath du
**descripteur de répertoire** (`readlink(/proc/self/fd/<dirfd>)`) était comparée à
`canon` — le chemin **du fichier** (`…/rules.fw`) — au lieu de `dir` (répertoire
parent). Mismatch systématique dès que le fichier n'est pas son propre répertoire,
donc sur **tout** `load` root → suite entière rouge (rond 2 sans sortie). Les
unitaires restaient verts : hors root, `open_trusted(confiance=true)` refuse à
l'étape uid avant d'atteindre cette comparaison.

Correctif (src/common/files.cpp) :
- `dirfd` : comparaison realpath ↔ `dir` (le répertoire) — le message détaillé
  reste symétrique ;
- le composant final n'est plus résolu par `weakly_canonical` sur le chemin
  entier : `base` reste le nom DEMANDÉ, `dir` = canonique du répertoire — un
  échappement « dernier maillon = lien symbolique » échoue en ELOOP dans
  openat2/O_NOFOLLOW (le test unitaire « lien symbolique final : refusé » passe
  à nouveau, pour la bonne raison cette fois) ;
- repli ENOSYS : vérification realpath du fichier ↔ chemin attendu
  (`dir/base`) inchangée dans son intention.

### Rounds 3 et 4 — correctifs de tests, suite verte

Après le correctif E043, les échecs restants n'étaient plus des défauts du
démon mais des **tests** (filtres BPF invalides, dépendance à une réponse
noyau pour S1, sonde de saturation S2 visant une source à l'intérieur du
flood, témoin A3 sur `payloadlen`, `tot_len` → `len`, `ip_frag` en v6,
kwargs A10) :

- `a0f9461` round 4 : scapy 2.8 (AH/`payloadlen`, `tot_len`→`len`), `ip_frag`
  v6, kwargs A10 — unitaires verts ;
- `cf6b55a`, `5d5e217`, `185837d`, `04c412c` : témoins A10 (nom de fonction
  Luau) et A3 (AH honnête), env du démon héritant de
  `LFWALL_TEST_FAIL_ATTACH`, `stop()` du sniff ;
- `5221ae3` les trois échecs fonctionnels (S2 flows/conns, S1 cache scope) ;
- `3103563` filtres BPF invalides + dépendance noyau de S1 ;
- `59e8e81` sonde de saturation S2 pointée sur une source **hors** du flood.

**Résultat : suite fonctionnelle verte, 105 passed** (HEAD `59e8e81`).

## 3. État des agents (10)

build, s1cache, loadertrust, fssec, bpfguards, attackmatrix, matrix2, conns, deploy,
fraglen — tous idle/delivered. Sessions supprimables seulement par le runtime ; rien
n'est en attente d'eux.

## 4. Reste à faire (M5)

- [x] Suite fonctionnelle root **verte** : 105 passed à HEAD `59e8e81` (rounds 1–2 :
      root cause E043 `openat2` ; rounds 3–4 : correctifs de tests seuls, cf. § 2).
- [x] Findings S1–S13 d'`audit.md` clos (mécanisme par identifiant :
      `ROADMAP-1.0.md` M5.1 ; posture normative : SPEC 9.1/D21).
- [x] `main` poussé (`origin/main` = `59e8e81`).
- [ ] **PART 7 — portes build/CI** (en cours, branche `sec/build-gates`) : checksec
      JSON (PIE/Full RELRO/NX/canary/FORTIFY/CET-IBT) sur `lfwall`, `lfwalld`,
      `lfwall-inspect` ; assertions sysctl + fragment auditd `-S bpf` ; ASan/UBSan +
      stdlib durcie (`_LIBCPP_HARDENING_MODE_EXTENSIVE`, `-D_GLIBCXX_ASSERTIONS`) ;
      `-Wunsafe-buffer-usage` propre ; budget d'instructions verifier par prog
      (≤ 90 % de 1 M) ; `LFW_MAX_SCAN` mort dans le code — à appliquer comme borne
      de chaîne côté compilateur ou à supprimer ; suite complète en `drv` **et** `skb`
      + un run TCX et un run clsact.
- [ ] **M9 — NAT IPv4** (D15) : SNAT/masquerade sur `lfw_flows`, réécriture IP/ports,
      collisions ; l'état NAT ne doit **jamais** ressusciter un flux évincé (test
      explicite, cf. audit PART 6 item 12). À ne pas lancer avant que les portes
      PART 7 soient vertes.
- [ ] **M5.2** docs : README, `lfwall(8)`/`lfwalld(8)`, exemples `.fw`/`.luau`,
      config de départ zéro-trust.
- [ ] **M5.3** version `1.0.0` (CMake + `--version`), CHANGELOG, SPEC → 1.0.
- [ ] **M5.4** soak : suite complète + `inspect` sous charge (relais du critère
      « p99 reload event-loss ≤ 2 paquets », `ring_drops` ≤ 0,01 % après 5 min).
- [ ] **Perf P3/P4/P1** — après le durcissement, dans cet ordre, chacun avec un
      commit before/after benchmark (audit PART 6 item 11) : P3 tombstone `inspect`
      dans `lfw_flows`, P4 porte `bpf_skb_pull_data` sur `skb_is_nonlinear`, P1
      routes en LPM + cache LRU « route retenue ».

## 5. Leçons d'orchestration (mémo)

1. La suite fonctionnelle = SEUL juge : build+unit non-root passaient déjà au round 1.
   Tout merge M5 doit être suivi d'un run root AVANT déclaration d'intégration.
2. Un agent (« fssec ») a livré des correctifs au prix d'effets de bord systémiques
   (chemins relatifs via openat2 IN_ROOT, seccomp) — réviser TOUJOURS les diffs
   touchant open/seccomp avant fusion, avec une sonde syscalls isolée quand doute.
3. `RESOLVE_IN_ROOT` + `AT_FDCWD` + chemin absolu = piège documenté ENOENT : ne plus
   jamais combiner ces trois-là sans test noyau-strict en amont.
