# lfwall 1.0 release roadmap

**1.0 thesis:** a deployable, trustworthy eBPF router-firewall — everything the
DSL expresses actually *enforces*, `inspect` runs Luau end-to-end, privilege is
separated, and it's observable. No compiled-but-ignored features in the shipped
surface.

## Scope decisions (2026-11-02, révisé 2026-11-10)
- **Routing (3.11): IN 1.0** — implement in-kernel routeset enforcement.
- **Zero-trust global default-deny: IN 1.0.**
- **Observability: IN 1.0, via spdlog** — `monitor` (stream des événements log
  sur le socket de contrôle) + `stats` (compteurs `lfw_stats` + `lfw_ring_drops`,
  rule_id résolu via l'IR de la révision active), `fw.log()` Luau +
  `log rate N/s` (GCRA réutilisé), export **syslog RFC 5424** dans lfwalld
  (spdlog, custom sink ; paquet système 1.17, `find_package(spdlog CONFIG)`,
  lié à lfwalld SEULEMENT — jamais au worker seccomp'd), plus sink JSONL
  fichier (20 lignes) et métriques Prometheus (`stats --prom`).
- **VLAN DSL matching: IN 1.0** (ABI v7) — `vlan 10`, `vlan 10-20`, sets,
  `cvlan` (QinQ C-tag), `vlan none` ; le parseur XDP parcourt déjà ≤2 tags.
- **D6 `fw.set()` from Luau: IN 1.0** — router `SET_OP` (déjà réservé) vers
  les sets dynamiques, validation côté démon.
- **Verdict `reject`: IN 1.0** — ICMP unreachable / TCP RST forgés en XDP.
- **NAT IPv4 (SNAT/masquerade, D15): IN 1.0** — conntrack existe (`lfw_flows`).
- **Extras retenue 1.0:** `lfwall flows` (dump conntrack), timeouts conntrack
  configurables, persistance des sets dynamiques au restart, canary deploy
  (`load --only <iface>` puis promote), allowlist par domaine via DNS→set
  (DNS déjà parsé côté worker + D6), matcher SNI/HTTP-host on-wire **sans
  déchiffrement** (le worker parse déjà SNI/HTTP).
- **Hors 1.0 (figé) :** inspection TLS avec déchiffrement (les deux phases du
  backlog #2 — le matching SNI on-wire ci-dessus en reste à la métadonnée),
  install offload NIC (6.1), HA/cluster, OTLP, R7 IR-JSON codec.

## Status (2026-11-28 — 1.0.0 complete)
All 1.0.0 milestones — M1, M2, M3, M4.1–M4.3, M5.0–M5.4, M6, M7 (M7.1–M7.5), M8 (`reject`), M9 (IPv4 NAT SNAT/masquerade), and Audit Rounds 1–2 security hardening — are **complete**:
- `fe8504a` M4.1 monitor/stream + stats; `1a84708` M4.2/M4.3 (`fw.log`, `log rate`, syslog RFC 5424 + JSONL); `83fa139` deep review.
- `5059966` M6 vlan/cvlan (ABI v7); `cf5cbae` M7/D6 `fw.set()`; `07291cd` M8 reject (forged RST/ICMP); `74af40f` end-to-end fixes.
- `39fac4e` / `b919547` DoS hardening (D1–D4, verified XDP detach, non-LRU HASH `lfw_flows`/`lfw_conns`).
- M5.1 (S1–S13) & PART 7 build gates (checksec, ASan/UBSan + hardened stdlib, Clang `-Werror=unsafe-buffer-usage`, BPF instruction budget).
- M9 IPv4 NAT (ABI v9) + modularized eBPF dataplane (`src/xdp/bpf_*.h`, ~6.9k insns per prog, `lfw_nat_fwd` stateful SNAT hint, fixed TC/XDP checksums, `reject_send` `__u32 csum_add` + endianness, `bpf_fib_lookup` `AF_INET`/`AF_INET6`, `policy inspect` verdict cache).
- Performance upgrades **P4** (non-linear skb pull gate), **P3** (`LFW_PENDING` in-flight inspect tombstone), and **P1** (O(1) LPM dst-CIDR route trie with shadowed-prefix first-match preservation + epoch-tagged LRU policy route cache).
- **M7.1 + M7.2** (`89150ef`): `lfwall flows` conntrack dump (`--json`, `--nat`, `--proto`), configurable conntrack timeouts (`ct timeouts { ... }` + per-rule `with timeout`, ABI v10), and global BTF helpers.
- **M7.3 + M7.4 + Audit Rounds 1–2** (`4eaed3e`): dynamic set persistence (`dyn_sets.json` with expiry pruning), domain sets & inline `domain "..."` rules with async RFC 1035 UDP DNS resolver (TTL/2 refresh), mandatory non-root `--user` when running as root with inspection enabled (H1), `lfwalld.pid.lock` exclusive `flock` (O24), tightened seccomp allowlist (`fcntl` restrictions, `ioctl` removed), DNS TXID/question/in-bailiwick validation, revision-before-swap + state save rollback, and `checksec` canary check.
- **M7.5**: canary deploy (`load --only <iface>`, `promote`, `abort`) backed by `lfw_active_if` (ABI v11).
- **M4.3**: Prometheus text metrics exposition (`lfwall stats --prom`).
- **M5.4**: soak & throughput sanity tests (including inspect-under-load).
- **M5.3**: `1.0.0` release documentation, `CHANGELOG.md`, and `SPEC.md` 1.0 update.

**Post-1.0 (non-goals for 1.0, unchanged):** `inspect stream` uprobe/kTLS attachers, NIC offload installation, HA/clustering, DNAT, OTLP export, QoS, and R7 IR-JSON codec.

## Milestones (dependency order; each sub-item is a Sonnet-subagent chunk)

### M1 — Finish the slow-path daemon (D20)  *(see Status above)*
- **M1.1 ✅ / M1.2 ✅ (pending the 3c-2b-ii commit)** — see Status.
- **M1.2** 3c — privilege separation. Split into two sub-chunks (advisor-reviewed):
  - **3c-1 (prerequisite, in flight):** make `BpfLoader::is_ours()` work WITHOUT
    `CAP_SYS_ADMIN`. It uses `bpf_prog_get_fd_by_id` (SYS_ADMIN-gated, not CAP_BPF),
    so a cap-dropped lfwalld would silently break `status()`, the attach/detach
    loops and `unload`. Fix: record our own program ids at deploy
    (`bpf_prog_get_info_by_fd` on our own fds — no SYS_ADMIN) into
    `pin_dir_/owned_prog_ids`, prune via netlink interface queries (CAP_NET_ADMIN),
    `is_ours` = membership test.
  - **3c-2:** spawner + cap drop.
    - lfwalld can't `SIGKILL` `nobody` workers after the drop (no `CAP_KILL`,
      uid0≠worker uid → EPERM). So **route kills through the spawner** (keeps
      SETUID/SETGID + **CAP_KILL**); track workers by **pidfd** (`pidfd_open`
      after fork, `pidfd_send_signal`, `waitid(P_PIDFD)` on poll-readable — no
      SIGCHLD handler, no pid-reuse race). lfwalld holds opaque handles; worker
      death = EOF/ECONNRESET on the socket (recv_msg already → Eof). `Worker`
      dtor = close socket + kill(handle), no waitpid.
    - Spawner hardening: fix target uid/gid once from `--user` at start, **refuse
      uid 0**, never take uid from a request; after fork cut caps to
      SETUID/SETGID/KILL + clear bounding set, `PR_SET_PDEATHSIG` + recheck
      getppid, `close_range()` all but its channel+stderr. Worker child before
      exec: `setgroups(0)`→`setresgid`→`setresuid` (verify with getres*), clear
      ambient caps, no_new_privs, PDEATHSIG, `close_range()`. Receive the worker
      fd in lfwalld with `recvmsg(MSG_CMSG_CLOEXEC)`.
    - lfwalld drop order (libcap 2.78): set `SECBIT_NOROOT`+`_LOCKED` and drop the
      bounding set while `CAP_SETPCAP` is still effective → `cap_set_proc` to the
      three caps → clear ambient → no_new_privs. **Do it before any thread exists**
      (caps are per-thread; step 4 must start its threads AFTER the drop). Fail
      closed without libcap (refuse to start as root, like seccomp).
    - Tests: DON'T bypass the spawner when `--user` is empty — instead the spawner
      skips only the setuid step when target uid == current uid, so the root-free
      unit test still covers fork/SCM_RIGHTS/pidfd kill+reap/EOF. Add a root-gated
      unit test (euid==0) for the real setuid path: worker as `nobody` returns a
      verdict, `/proc/<pid>/status` shows Uid=nobody + CapEff 0, kill(handle)→EOF
      (run via `sudo ./build/lfwall_tests`). Functional: harness starts lfwalld
      `--user nobody` (now cap-dropped); all 37 pass + assert lfwalld's CapEff/CapBnd
      are exactly the three bits.
  - NOTE (decide later, not 3c): lfwalld stays uid 0 (reduced caps), so it still
    has *owner* access to root-owned files (can chmod/rewrite /etc/passwd) — the
    drop is weaker than 8.1 implies. Moving to a dedicated uid later means
    re-keying `trusted_files_only` (currently `geteuid()==0`, would silently turn
    off) and changing state/pin dir ownership.
- **M1.3** Step 4 — wire the slow path: control loop on its own thread (Service
  behind a mutex), epoll over `lfw_events` + worker socketpairs + timerfd;
  flow-key from event fields; `lfw_verdicts` write with event epoch +
  CLOCK_MONOTONIC expiry; on-miss/overflow/timeout→policy; hot-reload SIGKILLs
  workers; rule_id→name, policy-inspect rule_id=0→`policy_<chain>`. **This makes
  `inspect` actually work** (today it only applies on-miss). Functional tests:
  inspect-allow (on-miss drops 1st SYN, retransmit from cache), timeout→policy,
  reload-changes-verdict, epoch aliasing.

### M2 — Kernel routing (spec 3.11)  *(independent of the daemon)*
- **M2.1** XDP/TC: evaluate `lfw_routes` before the chains (already compiled);
  first match marks out-ifindex + next-hop without stopping eval; on an accept
  verdict, redirect (`bpf_redirect`/FIB) instead of plain PASS. A drop never
  redirects (3.7.7).
- **M2.2** FIB lookup (`bpf_fib_lookup`) + gateway MAC resolution at load
  (static for 1.0; D13 dynamic re-resolution stays 1.x); populate
  `lfw_route.gw_mac`/`out_ifindex`.
- **M2.3** Functional tests: redirect to another veth, next-hop gateway, route
  marks + accept → forwarded, drop → not forwarded.

### M3 — Zero-trust default-deny  *(resolves open D8)*
- **M3.1** DSL `default drop|allow` at root (implicit root policy inherited) +
  per-hook override (`egress policy drop`); resolver + unit tests + golden IR.
- **M3.2** Kernel hook-default (hardcoded `drop ingress / allow egress` in
  `decide()`, bpf.c ~668) becomes a per-deployment map value written at deploy.
- **M3.3** Attach scope: to enforce default-deny, attach to all in-scope
  interfaces (define the set — all non-`lo`, or a declared list), extending the
  D17 "attach only covered" model.
- **M3.4** Functional tests: default-deny egress blocks un-whitelisted traffic;
  explicit allow rule/route whitelists it; `lo` handling.

### M4 — Observability (spdlog)  *(depends on M1)*
- **M4.1** `monitor` (stream des événements `type=0` sur le socket de contrôle :
  fan-out depuis le slow path, un consommateur noyau unique) + `stats`
  (`lfw_stats` per-CPU + `lfw_ring_drops`, rule_id résolu via l'IR de la
  révision active ; id ≥ LFW_POLICY_ID_BASE = policy de chaîne). Remplace
  les stubs exit-3. Nouveau type de requête + réponse streamée (trames
  JSON ligne par ligne jusqu'à EOF/max-events).
- **M4.2** baselog (événement structuré par règle déclenchante — déjà dans
  `lfw_event`) + `fw.log(level,msg,{fields})` Luau via message `LOG`
  worker→démon + DSL `with log "label"` + **`log rate N/s`** (GCRA `limit`
  appliqué aux événements de log).
- **M4.3** export syslog RFC 5424 dans lfwalld via **spdlog** (custom sink
  UDP/Unix, best-effort, pertes comptées) + sink JSONL fichier + métriques
  Prometheus (`stats --prom`). spdlog lié à lfwalld uniquement.

### M6 — ✅ COMPLETE (`5059966`, ABI v7) — VLAN matcher
- `LFW_F_VLAN`/`LFW_F_CVLAN` + champs id dans `pkt`/`lfw_entry`, bump
  `LFW_ABI_VERSION` ; DSL `vlan 10`, `vlan 10-20`, `vlan {10,20}`/`@set`,
  `cvlan …`, `vlan none`. Le parseur XDP compte déjà les tags.

### M7 — ✅ COMPLETE (M7.1–M7.5) — Dynamic sets, DNS allowlist, flows, conntrack timeouts, canary deploy
- **D6** `fw.set()` depuis Luau : `SET_OP` → validation démon → sets
  dynamiques uniquement.
- **DNS allowlist** : réponse DNS parsée (existant) → `fw.set()` des IP
  résolues d'un domaine épinglé.
- **`log rate`** (voir M4.2), **`lfwall flows`** (dump `lfw_flows`),
  timeouts conntrack DSL, persistance des sets dynamiques, canary deploy.

### M8 — ✅ COMPLETE (`07291cd`, tests end-to-end `74af40f`) — Verdict `reject`
- ICMP dest-unreachable / TCP RST forgés en XDP à la place du drop silencieux.

### M9 — ✅ COMPLETE (ABI v9, 109/109 functional tests green) — NAT IPv4 (D15)
- SNAT/masquerade backed by `lfw_flows` (plus cross-checked `lfw_nat_fwd` outbound hint for stateful `established` tracking): IP/port rewrite on both XDP-redirect and TC egress, FIB-before-SNAT fallback guard, DSL `masquerade;` / `snat to <IPv4>;`.

### M5 — Release hardening
- **M5.0 (transversal, exigence v1.0)** : messages d'erreur significatifs avec
  suggestions « vouliez-vous … ? » (style rustc) partout où un identifiant est
  comparé à une liste connue — mots-clés DSL, matchers, modificateurs, états,
  protos, sets, règles, hooks Luau — via `closest_match`/`did_you_mean`
  (common/diagnostic.hpp). `matcher_unknown` (dernier recours du sor) couvre
  les matchers inconnus côté syntaxe. Audit régulier : aucun E001 générique
  là où une liste existe.
- **M5.1** ✅ Verified security review — **closed for all S1–S13 findings**
  (security/performance audit of tree `a421cf1`, tracked normatively in SPEC
  9.1 / D21, with all PART 7 regression gates green).

  | ID | Sévérité | Statut | Mécanisme de clôture |
  |---|---|---|---|
  | S1 | High | **fait** | Clé du cache de verdicts `inspect` = (5-tuple, **ifindex, hook**) — un verdict appris sur une interface n'est jamais servi sur une autre ni sur l'autre hook ; `LFW_ABI_VERSION` → **v8** ; test `test_s1_cache_scope.py` (SPEC 3.6, 5.2). |
  | S2 | High | **fait** | `conns` **fail-closed** sous saturation de `lfw_conns` : échec d'insertion `BPF_NOEXIST` ⇒ « au-delà du seuil », verdict de la règle appliqué, sans consommer de jeton ; test jumeau `lfw_flows` (map pleine ⇒ pas de résurrection) (SPEC 3.5.2, 6.2). |
  | S3 | Medium | **fait** | `reject` sur trame VLAN = **`drop`** : plus aucune réponse forgée depuis des offsets décalés par les tags (802.1Q/QinQ) ; sonde A7 de la matrice d'attaque (SPEC 10.1). |
  | S4 | Medium | **fait** | Déploiement **attach-first / swap-last** (la bascule `lfw_active` est la dernière écriture) + **rollback automatique** vers la génération précédente sur échec post-swap, restauration des seuls attaches ajoutés ; injection `LFWALL_TEST_FAIL_ATTACH` (`ingress`, `egress` ou `post_swap`) ; test `test_s4_deploy_atomic.py`. |
  | S5 | Medium | **fait** | Intégrité du `.bpf.o` : **SHA-256** attendu (`--bpf-sha256`, `LFWALL_BPF_SHA256`, `SHASUMS256.txt`), vérifié **avant** le drop de privilèges, fail-closed sur divergence. |
  | S6 | Medium | **fait** | Lecture **fd-basée** des configs/scripts : `openat2` (`RESOLVE_BENEATH` + `RESOLVE_NO_MAGICLINKS`) + `fstat` sur le fd ouvert, revalidation à chaque refresh d'époque (plus de `stat`-puis-`ifstream`). |
  | S7 | Medium | **fait** | `unload` ne détache que les programmes **possédés** (`owned_prog_ids`) ; un prog étranger (Cilium, autre pare-feu) est signalé et laissé en place. |
  | S8 | Medium | **fait** | `fw.log()` des workers Luau passe par le **GCRA partagé** (clé `rule_id` avec le bit 31) : plus de contournement du rate-limit de log ; pertes comptées. |
  | S9 | Medium | **fait** | seccomp **deux niveaux** : denylist conservée et élargie (`process_vm_readv/writev`, `userfaultfd`, `bpf`) + **allowlist** du profil exact du worker (défaut `EPERM`). |
  | S10 | Low | **fait** | **Self-audit sysctl** au démarrage (`kernel.unprivileged_bpf_disabled`, `net.core.bpf_jit_harden`, avertissements machine-lisibles) + fragment **auditd** `-S bpf` livré. |
  | S11 | Low→Medium | **fait** | Fragments non initiaux : **défaut nftables** documenté (politique sans réassemblage, ports nuls, `state` les rejette sauf règle `fragment` explicite) — option (i) retenue, zéro map (SPEC 6.2). |
  | S13 | Low | **fait** | `len` **borné à la taille L3 réelle** de la trame, jamais la valeur déclarée (`tot_len`/`payload_len`) : les règles `len` ne matchent plus un mensonge de l'émetteur (SPEC 3.5.2). |

  Note : l'audit ne contient **pas** de finding S12 (son titre « S12 — S13 —
  S14 » est une coquille ; le corps couvre S13, la citation ICMP interne et
  le sous-comptage de `count()`/`lfw_stats`).

  **Performance upgrades (audit PART 6 item 11) — ✅ COMPLETE:**
  **P4** (non-linear skb gate for `bpf_skb_pull_data`), **P3** (`LFW_PENDING`
  tombstone in `lfw_verdicts` deduplicating concurrent slow-path uploads), and
  **P1** (O(1) `lfw_route_lpm` + epoch-tagged `lfw_route_cache` LRU + 0-route
  early exit).
- **M5.2** Docs: README, `lfwall(8)`/`lfwalld(8)` man pages, example `.fw` +
  `.luau` configs, a zero-trust starter config.
- **M5.3** Version bump → `1.0.0` (CMake + `--version`), CHANGELOG, SPEC → 1.0.
- **M5.4** Full suite green (unit + functional); a basic throughput/soak sanity
  (reload storm already covered; add an inspect-under-load check).

## Suggested order

Suite verte au 2026-11-10 (M1–M4, M6, M7-partiel, M8). Reste, dans l'ordre :
**M9 (NAT IPv4)** → M5.0 diagnostics suggestifs → M5.1 revue vérifiée
haute exigence → M5.2 docs/man + exemples → M5.4 soak → M5.3 version
1.0.0 + CHANGELOG. Les reliquats M7 (DNS allowlist, canary, persistance des
sets, timeouts conntrack, `lfwall flows`) s'insèrent après M9, au choix de
M5.

## Definition of done (1.0)
- All unit + functional tests green; no known critical/high findings from the
  verified review.
- No DSL feature compiles to a silent no-op: routing enforces; offload is
  documented best-effort; anything not enforced is a hard error or clearly
  "experimental".
- `inspect` runs Luau end-to-end under the privilege-separated, seccomp'd,
  cap-dropped daemon.
- Zero-trust default-deny available; `monitor`/`stats` work; syslog export works.
- Docs + examples + versioned + CHANGELOG.
