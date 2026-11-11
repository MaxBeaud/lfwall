# Continuation prompt — lfwall (D20 slow-path daemon)

Paste below the line into a fresh `claude` session in this repo.

---

Continuing **lfwall**, an eBPF (XDP+TC) Linux firewall with a declarative DSL
and Luau inspection. Spec `SPEC.md` (French, normative; read 3.6/3.7/7/8).
Comments/diagnostics/tests are French — keep that. We are building **D20, the
privilege-separated slow-path daemon** (8.1). **You orchestrate: subcontract
every implementation chunk to a Sonnet subagent** (to save tokens), review +
integrate + commit their diffs, and use the **advisor tool** for hard
technical questions. Subagents can't `sudo`, so every functional run goes to
the user: `sudo env PATH="$PATH" .venv/bin/python -m pytest tests/functional -v`.

## Target: 1.0
We are now targeting a **1.0 release** — see **`ROADMAP-1.0.md`** (authoritative).
1.0 = full router-firewall: routing (3.11) enforced in-kernel, zero-trust global
default-deny, `inspect` working end-to-end (D20), basic observability
(monitor/stats + syslog). Deferred to 1.x: TLS inspection, VLAN DSL, NIC offload
install, OTLP/JSONL exporters, D6 `fw.set()`, R7. The D20 work below is 1.0
milestone **M1**.

## Committed on `main` (in order)
- `66f65e5` D18 extra rulesets/routesets
- `e259b84` epoch ABI v5 (verdict-cache `lfw_epoch`, monotonic, bumped before
  `lfw_active` flip on deploy+switch_to; fixes slot-index aliasing)
- `0123796` 3a worker IPC + `lfwall-inspect` (worker_proto/worker/inspect_worker)
- `c3f2212` epoch functional test
- `db0f703` 2a `fw::daemon::Service` + `Output` sink (CLI logic lifted out of main.cpp)
- `ca0a42f` 3b seccomp lockdown (`lock_down()`, libseccomp denylist, PR_SET_DUMPABLE 0)
- `7ffd1f0` 2b-i `lfwalld` daemon + control protocol (JSON request / binary
  `{exit,out,err}` response over SOCK_STREAM; `send_command`; `dispatch`)
- `522ce9d` harden parser `string_value()` (trailing lone backslash) — the one
  valid finding from an external small-model review; its other "criticals" were
  false/mischaracterized (don't act on that review).
- `6bd98ba` fix TCX egress link fd leak the persistent daemon made permanent
  (capture `bpf_link__fd` before disconnect/destroy, `::close()` after).
- `ab9faf6` 2b-ii CLI → thin client over `LFWALL_SOCKET` + per-test `lfwalld`
  harness (full-socket, spec 8.2); `check` stays local; `version` degrades when
  the daemon is down; adds `test_daemon_ne_fuit_pas_de_descripteurs`.
- `b579639` 3c-1 `is_ours()` without CAP_SYS_ADMIN — records our own prog ids at
  deploy into `<state_dir>/owned_prog_ids.v<ABI>` (NOT the bpffs pin dir, which
  rejects regular files), prunes via netlink queries; prerequisite for cap drop.
- `a33ed65` 3c-2a drop lfwalld to CAP_BPF/NET_ADMIN/PERFMON (libcap) + load the
  BPF object from memory (read pre-drop, `bpf_object__open_mem`); `drop_caps()`
  is robust to the launch env (SETPCAP-gated steps, securebits read-modify-write,
  `std::size(kept)`, libcap-absent test skip) per a high-effort code review. 38
  functional + all unit tests pass; the daemon runs cap-dropped in the harness.

Working tree otherwise clean (only the planning docs `CONTINUE.md` + `ROADMAP-1.0.md`,
which are untracked/unmanaged — `CONTINUE.md` was accidentally tracked in `c3f2212`;
leave both unless the user decides otherwise).

### In flight / next
- **3c-2b-ii + M1.3 (step 4) — DONE, GREEN, committed** (`a421cf1` pour
  3c-2b-ii, `e7863c9` pour le slow path) : 42/42 fonctionnels + unitaires
  root compris. La bille est dans **M2/M3**.
- **M2 (routage noyau, 3.11)** — code DONE ce session (à committer après le
  `sudo` fonctionnel) :
  `bpf.c` : `route_lookup`/`route_one` AVANT les chaînes (bpf_loop sur
  `lfw_routes` de la génération active ; première matchante marque
  `route_mark`{out_ifindex,gw,gw_mac} ; fin de tableau = première entrée
  absente — l'interne est dimensionné au contenu) ; `forward_marked` au
  verdict ACCEPT (définitif OU provisoire on-miss allow) : bpf_fib_lookup
  (next-hop = gw si défini, sinon destination), refus → XDP_PASS (jamais de
  trou noir), ifindex FIB ≠ route → XDP_PASS, trames VLAN → XDP_PASS, sinon
  réécriture L2 + bpf_redirect. Drop ne redirige jamais. `pkt.vlan_tags`
  ajouté (interne, pas d'ABI).
  `loader.cpp` : `neighbor_mac()` (RTM_GETNEIGH exact via NDA_DST, netlink
  brut, timeout 1 s) — gw → MAC résolu AU CHARGEMENT, échec = erreur de
  déploiement (D13 : re-résolution à chaud en 1.x). gw_mac est aujourd'hui
  validation seule : la redirection passe toujours par la FIB à l'exécution.
  Tests M2.3 écrits : topologie de session étendue d'un netns `srv` derrière
  `lfwfw1`(lfwf1/lfws0, 10.78/24 + fd78::/64, voisins permanents, routes
  client/srv, rp_filter=0) ; forward IPv4+IPv6 dans les deux sens avec
  ip_forward=0 (prouve le XDP), drop ne redirige jamais, no-match → repli
  noyau (ip_forward), gateway résolue au chargement, gateway sans voisin
  rejetée. **Awaiting one `sudo env PATH="$PATH" python3 -m pytest
  tests/functional -v`** (le verify du bpf_loop sur lfw_routes passe à la
  charge réelle), puis commit "Enforce routesets in the kernel: route scan +
  FIB forward (M2 / 3.11)".

## Decisions locked (do not re-litigate)
- CLI scope = **Full socket (B)**: CLI is a thin client; `lfwalld` does all
  privileged ops. `check` only stays local.
- Privilege model = **spawner-before-drop**: a tiny spawner forked before
  lfwalld drops caps holds CAP_SETUID/SETGID; lfwalld keeps only CAP_BPF/
  NET_ADMIN/PERFMON.

## Remaining chunks, in order
1. **3c — setuid spawner + cap drop.** lfwalld startup order: bind+chmod(+chgrp
   `--group`, best-effort) the socket; open state; **fork the spawner** (drops
   to SETUID+SETGID only); lfwalld drops the bounding set then its caps to
   BPF/NET_ADMIN/PERFMON; serve. `--user` (nobody in tests); optional empty
   target = no setuid (root-free unit test). Check `pkg-config libcap`. The
   37 tests running against a cap-dropped daemon prove nothing needed was
   dropped; add a root functional test where the spawner launches a worker as
   `nobody` and a verdict comes back.
2. **Step 4 — wire the slow path into lfwalld.** Move the control accept loop to
   its own thread (the `// TODO(étape 4)` in lfwalld.cpp), `Service` behind a
   mutex; main thread runs an epoll over the `lfw_events` ringbuf + worker
   socketpairs + timerfd. Per inspect event: build `lfw_flow_key` **directly
   from the event fields** (no re-parse), dispatch to a worker, write
   `lfw_verdicts` with the **event's** generation (epoch) and CLOCK_MONOTONIC
   expiry; drop replies whose event-gen ≠ current. `rule_id`→`MapImage.rules[].name`;
   policy-inspect events carry `rule_id=0` → resolve via `(ifindex,hook)`→chain→
   `policy_<chain>`. Bounded queue, overflow→on-miss; worker timeout→chain
   policy; hot-reload SIGKILLs old workers. Spawn workers via the 3c spawner.
   Functional: inspect-allow (on-miss drops 1st SYN, retransmit served from
   cache), timeout→policy, reload-changes-verdict, epoch aliasing (reload→
   reload serves no stale verdict).
3. **Step 5 — `monitor` + `stats` over the socket (7.3).** Stream `type=0` log
   events; expose `lfw_stats` (rule_id/policy ids) + `lfw_ring_drops`; resolve
   rule_id via the active IR. Replaces the exit-code-3 stubs. Needs streaming
   control responses / new request types.
4. **D6 — `fw.set()` from Luau (4.3).** `SET_OP` already reserved in
   worker_proto; route `set_op`→lfwalld validation→`set_add`/`set_remove`
   (dynamic sets only); `contains` on any set.

Also still open pre-D20: routes applied in kernel (3.11), NIC offload install
(6.1), R7 (IR JSON codec), S9 (env honored as root — 2a/2b advanced it).

## Built architecture (reference)
- `control.hpp`: `Request{cmd,load,dry_run,json,revision,force,action,name,element,timeout}`,
  binary `Response{exit,out,err}`, `send_command(socket,req)`, `dispatch(req,Service,Output)`.
  lfwalld flags `--state-dir/--pin-dir/--bpf-object/--socket/--group`; single-thread accept loop.
- `worker_proto.hpp`: INIT/READY/EVENT/VERDICT/SET_OP(reserved), length-prefixed SEQPACKET,
  bounds checked before alloc. `spawn_worker` (socketpair+posix_spawn, **no setuid yet** — 3c adds it),
  `Worker::inspect`. `inspect_worker`: INIT→Inspector(eager CodeGen)→READY→`lock_down()`→EVENT loop.
- `Service`/`Output` in lfwall_core; `Loader` is fresh per op (`Service::loader()` = `make_loader`),
  `~BpfLoader` closes `obj_`; XDP via `bpf_xdp_attach`, egress via pinned TCX link (clsact fallback).

## VLANs (answer to the in-session question — record for future)
- **Filtering/blocking of VLAN-tagged traffic: YES.** The XDP parser traverses
  up to `LFW_MAX_VLAN_TAGS` (2) tags — 802.1Q and QinQ 802.1ad — to the inner
  IPv4/IPv6+L4; all DSL matchers (proto/addr/ports/state/conns) apply to the
  inner packet. More than 2 tags → drop (fail-closed).
- **Matching on the VLAN id in the DSL: NO.** There is no `vlan` matcher keyword
  in the grammar/sema. The tag is exposed read-only to Luau (`pkt … vlan`,
  inspect.cpp ~350, SPEC ~779), so a Luau `inspect` function can be VLAN-aware,
  but a static `.fw` rule cannot match the tag.
- **VLAN routing / tag push-pop / VLAN-aware redirect: NO.** The routeset routes
  on inner IP only. (Kernel VLAN subinterfaces like `eth0.10` work as attach
  targets since they're ordinary netdevs, but that's the kernel, not lfwall.)
- Possible future work if VLAN filtering/routing is wanted: add a `vlan`
  matcher (`LFW_F_VLAN`) carrying the parsed tag into the entry match, and VLAN
  tag push/pop in the routeset redirect path.

## Backlog epics (user-requested 2026-11-02 — design, then schedule after D20)

> **Révision 2026-11-10 : tout passe en v1.0** (voir ROADMAP-1.0.md) : M4
> observabilité via **spdlog** (monitor/stats + syslog RFC 5424 + `fw.log` +
> `log rate`), matcher **vlan** (ABI v7), **D6 `fw.set()`**, verdict
> **reject**, **NAT IPv4**, plus `lfwall flows`, timeouts conntrack,
> persistance des sets dynamiques, canary deploy, allowlist DNS→set.
> Restent en 1.x : TLS inspection, offload NIC install, HA/cluster, R7.
> Ordre : M4.1 → revue de code approfondie (perfo + sécu) → M4.2/4.3 → M6
> → M7 → M8 → M9 → M5.
1. **VLAN in the DSL (802.1Q + QinQ).** Data path already walks ≤2 tags.
   Proposed matcher (numeric, existing style): `vlan 10`, `vlan 10-20`,
   `vlan {10,20}`/`@vids`, `cvlan <…>` (inner/QinQ C-tag), `vlan none`
   (untagged). Add `LFW_F_VLAN`/`LFW_F_CVLAN` + id fields to `pkt`/`lfw_entry`
   (ABI bump); routeset VLAN *matching* comes free. Phase 2: VLAN tag push/pop
   on routed redirect (`bpf_xdp_adjust_head`). (User floated `vlan ""` string
   syntax — only if *named* VLANs via a `set` mapping; ids are numeric 1–4094.)
   OPEN: numeric vs named syntax.
2. **TLS/L7 inspection ("SSL unpacking").** eBPF can't decrypt transit TLS
   (needs key/MITM). Real options: (a) **on-wire handshake metadata** —
   SNI/JA3-JA4/cert from the ClientHello in the packet path, works on transit,
   no decryption; (b) **local plaintext** via uprobes on SSL_read/SSL_write
   (OpenSSL/BoringSSL/GnuTLS/NSS/Go) or kTLS — host-local processes only,
   reuses the D20 Luau worker/Inspector (pkt→`stream` of plaintext+pid/comm/dir),
   enforcement coarse (socket reset / process kill). Generalizes to a
   probe/hook framework (uprobe/tracepoint/kprobe → Luau). Big epic (D21+).
   DECISION: **both, phased** — Phase 1 = on-wire handshake metadata
   (SNI/JA3-JA4/cert CN) matched in the packet path (transit, no decryption:
   add `tls`/`sni`/`ja3` matchers + ClientHello/cert parse in XDP, ABI bump);
   Phase 2 = uprobe/kTLS local-plaintext plane reusing the D20 Luau worker.
3. **Logging → syslog/OTLP/sysmon** (expands step 5). baselog = structured
   event per triggering rule (mostly in `lfw_event`); userdef = Luau
   `fw.log(level,msg,{fields})` via a new worker→daemon `LOG` message (sibling
   of reserved SET_OP) + DSL `with log "label"`/fields. lfwalld exporters:
   syslog RFC5424, OTLP (events→logs, counters/ring-drops→metrics), JSONL for
   SIEM. Best-effort (ring lossy; drops in `lfw_ring_drops`). CLARIFY: severity
   levels, payload size/privacy policy, stable field schema. DECISION: ship
   **all three exporters** (syslog RFC5424, OTLP logs+metrics, JSONL); order
   within the chunk is implementer's choice.
4. **Scoped dropping / zero-trust default-deny** (resolves open D8). DSL
   `default drop` at root (implicit root policy = drop, inherited) + per-hook
   override (`egress policy drop`); make the kernel hook-default (hardcoded
   `drop ingress / allow egress` in `decide()`, bpf.c ~668) a per-deployment map
   value. CONSTRAINT: enforcing default-deny needs the program *attached* to the
   iface (unattached = kernel allow) → attach TCX egress to all in-scope
   interfaces, extending the D17 attach model. DECISION: **global default-deny
   + overrides** — root `default drop` denies EVERYTHING (both hooks, all
   in-scope ifaces) unless whitelisted by a chain/rule; attach TCX egress to all
   governed interfaces. (Define the "in-scope" interface set — e.g. all non-`lo`,
   or a declared list — when implementing.)

Suggested order: finish D20 first (3c, step 4), then #4 zero-trust default-deny
and #1 VLAN matching (both front-end-heavy, high value), fold #3 logging into
step 5, then #2 TLS Phase 1 (handshake metadata), then #2 Phase 2 + the rest.

## Conventions
C++26/GCC16, CMake+Ninja, `std::expected`, `std::print`. Edit/Write (not sed).
Every kernel/CLI change needs a functional test; every front-end change a unit
test; golden IR via `LFWALL_UPDATE_GOLDEN=1`; bump `LFW_ABI_VERSION` on any
incompatible map change; BPF `clang -target bpf -mcpu=v3`; egress TCX (kernel
≥6.6, clsact fallback; running kernel 7.2). Functional suite needs real root
(sudo has a password) → ask the user. Subagent build without BPF toolchain:
`cmake -S . -B build -G Ninja -DLFWALL_BUILD_BPF=OFF`. Worktree subagents commit
on their branch (durable, then ff-merge); main-tree subagents do NOT commit —
the orchestrator reviews and commits. `tests/functional/__pycache__` may be
root-owned from sudo runs (`sudo rm -rf` to clean).

## Handoff note (post-74af40f) — M6 vlan matcher + M8 reject fixed; 3 failures to re-check

Committed `74af40f` fixes the last two long-standing functional failures
(`test_vlan_matcher`, `test_reject_sends_rst`). **Task at hand:** re-run the
full functional suite as the user and confirm green:
`sudo env PATH="$PATH" python3 -m pytest tests/functional/test_firewall.py -q`
Last full run after the fix: `3 failed, 60 passed` — the 3 failures
(`test_interface_without_chain_is_not_filtered`,
`test_interface_removed_from_config_is_detached`,
`test_no_matching_route_falls_through_to_kernel`) all PASSED in the previous
full run and nothing since touched their code path → suspect flake/timing, but
verify; if they reproduce, get the assertion text with `-k` on those three.

### Lessons learned (do not re-derive)
1. **Scapy paren bug (root cause of the "vlan" saga):** in test packet
   builders, `f'Ether(dst=".."{t})/IP(...)'` puts the tag INSIDE the Ether()
   call — scapy then sends an untagged frame with a garbage dst. Correct:
   `f'Ether(dst=".."){t}/IP(...)'`. The old "veth absorbs the 802.1Q tag
   before XDP" theory was wrong — the diag probes had the same bug. With the
   paren fixed, ingress XDP on veth sees the tag normally (rxvlan offload is
   off in conftest) and `test_vlan_matcher` passes on the original ingress
   chain.
2. **BPF verifier rules that bit us (kernel 7.2):**
   - combined call-chain stack ≤ 512 B — a `rbuf[114]` in `reject_send`
     pushed it to 640 → `-EACCES`. Solution: no stack reply buffer; rewrite
     the packet in place field by field.
   - after `bpf_xdp_adjust_head` with a *variable* delta, the re-read
     `ctx->data` has a negative min offset → any access rejected. clang CSEs
     `-delta` into `need`, so "correlating" the expression doesn't help.
     Solution: don't use adjust_head at all; in-place rewrite + XDP_DROP
     fail-closed when the frame is too small.
   - stack accesses must be naturally aligned (u32→4B); packet accesses need
     not. Struct casts on `__u8*` stack pointers make clang assume alignment —
     avoid them on stack buffers.
   - variable-length packet copy loops need a per-access bounds check; the
     verifier doesn't propagate `oe+oread<=end` through the loop.
3. **veth native XDP quirk:** XDP_TX / redirect-to-self on veth in *native
   (drv) mode silently drops (-ENXIO; peer must have an XDP prog). Fix in
   `loader.cpp`: attach generic (skb) mode on veth, detected via
   `ETHTOOL_GDRVINFO` ioctl (`/sys/class/net` is NOT netns-aware — readlink
   there always fails inside a netns). `LFWALL_XDP_MODE=skb|drv` still forces
   a mode. Symptom was: reject rule counter incremented but the forged RST
   never appeared (ethtool `-S` showed `xdp_drops` rising, `xdp_redirect: 0`).
4. **AF_PACKET `sendto` ENOBUFS = qdisc drop** (NET_XMIT_DROP), e.g. a packet
   shot by a TC egress `policy drop` — useful signal when a scapy `sendp`
   "fails".
5. Diagnostic method that worked: temporary `count(9000xx)` stats bumps in
   the BPF prog to locate which early-return fired, plus hex dumps of sniffed
   frames. The scratch diag file `tests/functional/test_zz_diag_tmp.py` was
   deleted after use — don't recreate it in-tree.

## Reprise après session corrompue (2026-11-10 ~22h)

La session précédente s'est terminée incohérente : un revert de 958 lignes
(M6 vlan, M7/D6 fw.set, M8 reject + conftest/loader plus vieux) était STAGÉ sur
l'index, alors que les PoC non suivis (`test_poc_dos_filters.py`,
`test_poc_reject_runt.py`) supposent les features committées. Les 4 erreurs
`E001 — verdict attendu (allow, drop…)`, le `Argument list too long` et les
échecs D4/stats de la dernière suite (3 failed/61 passed/4 errors) sont des
artefacts de corruption, pas des bugs du code committé.

Rétabli dans cette session :
- `git restore --source=HEAD --staged --worktree :/` — revert bogus annulé ;
  patches de secours conservés sous /tmp/lfwall-backup/ (staged, unstaged,
  combined, stash0).
- `git stash apply stash@{0}` (le stash est CONSERVÉ en secours) : ré-applique
  le WIP complet — loader (debug attach `LFWALL_DEBUG_ATTACH`, unload strict
  2e passe), agent.py (`flood` template scapy en un seul argv + `sniff(dump=N)`) ;
  et conftest (`_clear_orphan_xdp` + diag liens sur échec).
- Tests PoC D4 corrigés : `agent("flood", template=…)` au lieu de send(liste) ;
  70k/270k paquets passés en argv faisaient un E2BIG sur `ip` (OSError Errno 7).
- Nettoyage d'artefacts de corruption dans test_d1 (branche morte dupliquée,
  commentaire « 增至 » → français).
- Build complet (y compris lfwall.bpf.o) + unitaires : OK.

**Résolution (fin de session du 10-11, suite VERTE au final)** :

- Premier run post-réparation : 5 échecs réels, tous diagnostiqués puis
  corrigés dans `39fac4e` :
  1. `test_interface_removed_...` — `bpf_xdp_detach(idx, 0)` échouait en
     silence (le noyau exige les bits de mode de l'attachement). Fix :
     `detach_xdp()` interroge le mode courant (bpf_xdp_query attach_mode),
     détache avec ces drapeaux, vérifie ; appelé aux 3 sites.
  2. `test_d4_flows` — contrôle pré-flood : aucune règle n'admettait le
     sens réponse → ajout `rule "resp" allow tcp sport 80 state established`.
  3. `test_d4_conns` — fenêtre GCRA de 1 s expirée pendant le flood (le
     blocage post-flood était invérifiable) → 300 s ; et maps
     `lfw_flows`/`lfw_conns` LRU→HASH (jamais d'éviction d'un client légitime,
     expiration paresseuse à la lookup inchangée).
  4. `test_runt_v4/v6` — scapy ne tronque pas la trame à la sérialisation
     (54 o partent quand même, lectures en bornes → RST forgé légal).
     Builders : `raw(...)[:42]` / `[:62]` — vrais runts, fail-closed respecté.
- Run suivant : **71 passed, 1 skipped** (le skip D1 = borne par chaîne) ;
  `b919547` convertit ce skip en succès vert. Prochain run attendu : 72
  passed.
- Le stash `etat post-m6 (wip) avant retour` {0} est couvert par les commits
  (`39fac4e`, `b919547`) — droppable après revue ; patches de secours aussi
  sous /tmp/lfwall-backup/ (éphémère).
- Spéc (SPEC.md) mise à jour consécutivement aux fixes : `conns` (3.5.2) et
  table de flows (5.2, 6.2) décrits « hash borné, jamais évincé ».

**Restant (ROADMAP)** : M9 NAT IPv4 → M5 durcissement (M5.0 diagnostics
suggestifs, M5.1 revue vérifiée, M5.2 docs/man + exemples, M5.4 soak,
M5.3 version 1.0.0 + changelog) ; reliquats M7 (DNS allowlist, canary,
persistance des sets, timeouts conntrack, `lfwall flows`) après M9.
