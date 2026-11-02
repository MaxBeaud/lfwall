# Continuation prompt — lfwall (D20 slow-path daemon)

Paste everything below the line into a new `claude` session started in this
repository.

---

You are continuing work on **lfwall**, an eBPF (XDP + TC) Linux firewall with
a declarative DSL and Luau inspection scripts. The spec is `SPEC.md` (French,
v0.3) and is normative; read sections 3.6, 3.7, 7 and 8 before changing
behavior. Code comments, diagnostics and the spec are in French; keep that.

We are building **D20 — the privilege-separated slow-path daemon** (spec 3.6,
8.1). You orchestrate: **subcontract each well-scoped chunk to a Sonnet
subagent**, review/integrate its diff, and use the **advisor tool** (stronger
reviewer, sees the full transcript) for technical questions. Subagents cannot
run `sudo`, so every functional run (needs root, sudo has a password) goes to
the user; a single test is e.g. `-k epoch`.

## Current state

Committed on `main`:
- `66f65e5` D18 — extra rulesets/routesets.
- `e259b84` **epoch ABI v5** — verdict-cache generation separated from the
  map-in-map slot. New `lfw_epoch` map (ARRAY[1], u32), stamped into
  `ev->generation` and compared at the cache lookup by XDP; loader bumps it
  **before** flipping `lfw_active`, on both `deploy` and `switch_to`. Fixes a
  stale-verdict aliasing bug (slot index only has 2 values). `LFW_ABI_VERSION`
  4→5 (pins now live under `<pin_dir>/v5/`).
- `0123796` **step 3a** — worker IPC + `lfwall-inspect`:
  - `src/daemon/worker_proto.{hpp,cpp}` — binary, length-prefixed,
    `SOCK_SEQPACKET`. Types INIT/READY/EVENT/VERDICT (`SET_OP=5` reserved for
    D6). Bounds checked **before allocation** (INIT ≤ 1 MiB, others ≤ 8 KiB,
    frame ≤ 256). `recv_msg` peeks the header (`MSG_PEEK|MSG_TRUNC`); decoders
    validate every untrusted length. Layout:
    INIT `u32 budget_ms, u64 mem_limit, u32 bytecode_len, bytecode`;
    READY `u8 ok, u16 err_len, err`;
    EVENT `u64 req_id, u8 hook, u32 ip_len, u16+iface, u16+rule, u16+frame`;
    VERDICT `u64 req_id, u8 result (0 allow/1 drop/2 sans avis), u16+err`.
  - `src/daemon/worker.{hpp,cpp}` — `Worker{Fd sock; pid}`,
    `spawn_worker(exe, script, budget=50ms, mem=32MiB, ready_timeout=10s)`
    (socketpair + `posix_spawn`, **no setuid yet**), `Worker::inspect(EventMsg,
    timeout=2s)`; dtor SIGKILL + waitpid.
  - `src/daemon/inspect_worker.cpp` — `lfwall-inspect` binary, `--fd N`.
    Mandatory startup order: receive INIT → construct `luau::Inspector`
    (eager CodeGen) → send READY → **lockdown placeholder
    `// TODO(3b/3c)`** → EVENT/VERDICT loop. Frame is parsed **in the worker**,
    never in the parent.
  - `CMakeLists.txt`: `lfwall-inspect` executable; `worker`/`worker_proto` in
    `lfwall_core`; `LFWALL_INSPECT_BIN` macro on `lfwall_tests`. Unit test
    "worker d'inspection" in `tests/main.cpp`.

Uncommitted (in the working tree):
- `tests/functional/test_firewall.py`:
  `test_epoch_increases_on_reload_and_rollback` — **NOT YET RUN** (needs root).
  Reads `<LFWALL_PIN_DIR>/v5/lfw_epoch` via a raw `bpf(2)` ctypes syscall
  (`bpftool` isn't installed here); asserts the epoch strictly increases across
  load → reload → load → rollback. Helper `_read_epoch` sits just above the
  test.

## First steps

1. Build: `cmake --build build` then `./build/lfwall_tests` (expect
   `tous les tests passent`, incl. "worker d'inspection").
2. Ask the user to run the full functional suite — this is also the first
   real validation of the epoch BPF change (compiling `.bpf.o` never ran the
   verifier):
   `sudo env PATH="$PATH" .venv/bin/python -m pytest tests/functional -v`
   Expect **36 passed**. If only `test_epoch_increases_on_reload_and_rollback`
   fails, it's the ctypes `bpf_attr` struct offsets — fix them. If an existing
   test fails, that's a real regression from `e259b84` — investigate.
3. If green, commit the epoch test on `main`.

## Decisions already made this session (do not re-litigate)

- **CLI scope = Full socket (B).** The CLI becomes a thin client; all
  privileged ops go over `/run/lfwall.sock` and `lfwalld` performs them.
  (User chose B over the incremental option.)
- **Privilege model = spawner-before-drop.** A tiny spawner process, forked
  **before** `lfwalld` drops caps, holds `CAP_SETUID`/`CAP_SETGID` and does
  nothing but `fork`+`setuid(lfwall)`+`exec` on request. `lfwalld` proper keeps
  only `CAP_BPF`/`CAP_NET_ADMIN`/`CAP_PERFMON` (8.1) and cannot regain root.

## Carry-forward technical constraints (from the design + advisor)

- **lfwalld event loop:** one `epoll` over the `lfw_events` ringbuf fd + worker
  socketpairs + `timerfd` deadlines; never block on a worker. Bounded dispatch
  queue; on overflow drop the event so the kernel's `on-miss` verdict stands.
- **Build the `lfw_flow_key` directly from `lfw_event` fields**
  (family/proto/src/dst/sport/dport are already in the event) — no re-parse for
  the key. Cache key is oriented (as-seen), matching XDP.
- **Cache writes** use the **event's** `generation` (the epoch), never
  "current"; **drop any worker reply whose event-generation ≠ the
  currently-loaded generation.** `expires_ns` uses **CLOCK_MONOTONIC**
  (`bpf_ktime_get_ns`).
- **Entry-point resolution:** concrete inspect events carry `rule_id` →
  `MapImage.rules[rule_id].name` (the Luau function). **Policy-inspect events
  carry `rule_id = 0`** → resolve via `(ifindex, hook)` → chain →
  `policy_<chain>` (anon chains: `policy_ingress`/`policy_egress`).
- **Ringbuf is single-consumer:** once lfwalld drains `lfw_events`, `monitor`
  **must** subscribe via the socket — it cannot read the ring directly. lfwalld
  therefore also handles `type=0` log events.
- **Worker lockdown ordering:** seccomp goes in **after** CodeGen (Luau JITs
  native code once at load, needing `PROT_EXEC`); then deny `open*`, `socket`,
  `connect`, `execve`, `PROT_EXEC` `mmap`/`mprotect`, and cross-process `kill`.
- **Resilience (3.6.5):** lfwalld exiting must **not** detach anything; cached
  verdicts and `on-miss` keep working while it's down. Startup reads state and
  never redeploys.

## Remaining work, in order (each a subagent chunk; functional run to user)

1. **2a — service-layer extraction, output-sink transport (pure refactor,
   zero behavior change).** Lift the privileged ops now inlined in
   `src/cli/main.cpp` (`load`/`reload`/`rollback`/`unload`/`status`/
   `set_command`/`toggle_module`/`list_modules`, plus `Session`'s Store+lock
   ownership) into a `fw::daemon::Service` in `lfwall_core` that writes to an
   injected **`Output` sink** (`{out, err, exit}` buffers) instead of
   `std::println`. The CLI wires an `Output` to real stdout/stderr and prints
   the same bytes. Path/overrides come from `Service` ctor params, **not**
   `default_*()` env lookups. The existing 36 functional tests (stderr text,
   exit codes) prove parity — ask the user for a run, expect **identical**
   results, before committing. No socket yet.
2. **2b — socket + `lfwalld` + thin-client CLI + harness rewrite.** `lfwalld`
   (root) owns a `Service`, serves **JSON over a length-prefixed `SOCK_STREAM`**
   on `/run/lfwall.sock` (`0660`, group `lfwall-admin`); reuse the
   `request_json`/`request_from` codec in `state.cpp` for the LoadRequest.
   CLI serializes each subcommand and replays `{exit,out,err}`; `check` stays
   **local & unprivileged** (`run_frontend` directly); `version` degrades
   (revision unknown) and an unreachable daemon → exit 1 naming the socket
   path. **Compilation + file-trust (8.2) move into the daemon** (it reads
   `.fw`/`.luau` as root). lfwalld flags: `--state-dir --pin-dir --bpf-object
   --socket --user`. Serve control on a **separate thread** from the (future)
   ringbuf loop, `Service` behind a mutex. Cap the frame length. CLI stops
   reading `LFWALL_PIN_DIR`/state env (advances S9). Rewrite the functional
   harness to launch an `lfwalld` fixture in the fw netns (flags, not env);
   teardown = `lfwall unload` then stop the daemon. **No cap drop yet** (3c).
   This is the big refactor — isolate it before any slow-path code.
3. **3b — seccomp lockdown.** Fill the worker's placeholder: `no_new_privs` +
   seccomp after CodeGen (see ordering above). libseccomp (check pkg-config)
   or raw BPF. Test that `open()`/`socket()` kill the worker.
4. **3c — setuid spawner + cap drop.** Spawner forked before lfwalld drops
   caps; `--user` (nobody in tests); optional empty target = no setuid
   (root-free tests). lfwalld drops to the three caps.
5. **Step 4 — wire the slow-path into lfwalld.** Ringbuf drain → worker pool →
   `lfw_verdicts` write (event epoch, monotonic expiry) → on-miss / overflow /
   timeout→policy / hot-reload SIGKILLs old workers. Functional tests:
   inspect-allow (on-miss drops first SYN, retransmit served from cache),
   timeout→policy, reload-changes-verdict, **and the epoch aliasing test** is
   fully meaningful here (reload→reload no longer serves a stale verdict).
6. **Step 5 — `monitor` + `stats` over the socket (7.3).** Stream `type=0` log
   events; expose `lfw_stats` (rule_id/policy ids) + `lfw_ring_drops`; resolve
   rule_id via the active revision's IR. Replaces the current exit-code-3 stubs.
7. **D6 — `fw.set()` from Luau (4.3).** `SET_OP` is already reserved in
   `worker_proto`; route `set_op` → lfwalld validation → `set_add`/`set_remove`
   on dynamic sets only. `contains` on any set.

Also still open from before D20: routes applied in the kernel (3.11), NIC
offload install (6.1), and review deferrals R7 (IR JSON codec) / S9
(`LFWALL_*` env honored as root — 2b/2a already move this forward).

## Conventions

- C++26 (GCC 16), CMake + Ninja, PEGTL 4, `std::expected`, concepts,
  `std::print`. Helpers: `common/parse.hpp`, `common/files.hpp`,
  `common/fd.hpp`, `common/json.hpp`.
- **Use Edit/Write for code (not sed/python)** so diffs are reviewable.
  Subagents in an isolated worktree should commit on their branch (durable);
  subagents in the main tree should NOT commit — the orchestrator reviews and
  commits.
- Every kernel-side or CLI-behavior change needs a functional test; every
  front-end change a unit test. Golden IR: `LFWALL_UPDATE_GOLDEN=1`, review the
  diff. Bump `LFW_ABI_VERSION` on any incompatible map change. BPF object:
  `clang -target bpf -mcpu=v3`. Egress via TCX (kernel ≥ 6.6, clsact fallback);
  running kernel is 7.2.
- Functional suite needs real root for XDP/TC loading; sudo has a password, so
  **ask the user to run it**. For a subagent build without the BPF toolchain:
  `cmake -S . -B build -G Ninja -DLFWALL_BUILD_BPF=OFF`.
- Housekeeping: `tests/functional/__pycache__` may be root-owned from sudo runs
  (harmless when running under sudo; `sudo rm -rf` to clean).
