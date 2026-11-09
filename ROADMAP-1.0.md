# lfwall 1.0 release roadmap

**1.0 thesis:** a deployable, trustworthy eBPF router-firewall — everything the
DSL expresses actually *enforces*, `inspect` runs Luau end-to-end, privilege is
separated, and it's observable. No compiled-but-ignored features in the shipped
surface.

## Scope decisions (2026-11-02)
- **Routing (3.11): IN 1.0** — implement in-kernel routeset enforcement.
- **Zero-trust global default-deny: IN 1.0.**
- **Observability: BASIC** — working `monitor`/`stats` + a syslog/journald exporter.
- **Deferred to 1.x:** TLS inspection (both phases), VLAN DSL matching, NIC
  offload *install* (6.1), OTLP + JSONL exporters, D6 `fw.set()` from Luau,
  R7 IR-JSON codec. (See CONTINUE.md "Backlog epics" for the 1.x designs.)

## Status (2026-11-03)
**M1 nearly done.** Committed on `main`: 2b-ii (thin-client CLI + per-test daemon
harness), the TCX fd-leak fix, parser hardening, **3c-1** (`is_ours` without
CAP_SYS_ADMIN, `6bd98ba`/`b579639`), **3c-2a** (cap drop to the three caps + load
BPF from memory, review-hardened, `a33ed65`), **3c-2b-i** (worker `Spawner`
process: `SCM_RIGHTS` fd-passing, `pidfd` kill/reap, `Worker` handle, `5a6a925`).
38 functional + all unit tests green at each step.
**Uncommitted / pending:** **3c-2b-ii** (worker setuid-to-`--user` + lockdown
[`setgroups`/`setresuid`, ambient clear, nnp, PDEATHSIG, `close_range`], spawner's
own cap reduction via shared `reduce_caps`, seccomp `pidfd_*` deny, root-gated
`worker non privilégié` test) — code done, non-root green; awaiting one
`sudo ./build/lfwall_tests` to confirm the root setuid path, then commit. Tests
stage `lfwall-inspect` under `/tmp` because a cap-reduced root worker (no CAP_DAC_*)
can't traverse the dev home (700) — production installs it at a 755 system path.
**That completes 3c / the privilege-separation machinery.** Remaining in M1: only
**M1.3 / step 4** below (wire the spawner into `lfwalld` + the slow-path loop).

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

### M4 — Observability, basic  *(depends on M1)*
- **M4.1** Step 5 — `monitor` (stream `type=0` log events over the control
  socket) + `stats` (`lfw_stats` rule/policy counters + `lfw_ring_drops`),
  rule_id resolved via the active revision's IR. Replaces the exit-3 stubs.
  Needs a streaming control-response path / new request types.
- **M4.2** baselog (canonical structured event per triggering rule — mostly in
  `lfw_event`) + userdef: Luau `fw.log(level,msg,{fields})` via a new
  worker→daemon `LOG` message (sibling of reserved `SET_OP`); DSL `with log "label"`.
- **M4.3** syslog/journald exporter (RFC 5424) in `lfwalld`, best-effort
  (ring is lossy; drops counted). Stable field schema for SIEM correlation.

### M5 — Release hardening
- **M5.1** Verified `/code-review high src/` (this model, not the Haiku list);
  fix criticals + highs.
- **M5.2** Docs: README, `lfwall(8)`/`lfwalld(8)` man pages, example `.fw` +
  `.luau` configs, a zero-trust starter config.
- **M5.3** Version bump → `1.0.0` (CMake + `--version`), CHANGELOG, SPEC → 1.0.
- **M5.4** Full suite green (unit + functional); a basic throughput/soak sanity
  (reload storm already covered; add an inspect-under-load check).

## Suggested order
M1 (finish, in flight) → then M2 (routing) and M3 (default-deny) can run in
parallel tracks (data-path/loader vs resolver/attach — mind the shared
`decide()`/attach code, serialize those edits) → M4 after M1 → M5 last.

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
