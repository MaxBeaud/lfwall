# lfwall

**lfwall** is a Linux router-firewall built on eBPF. Filtering and forwarding
happen in the kernel — XDP on ingress, TC on egress — and are driven by BPF
maps compiled from a small declarative language. Anything that genuinely needs
computation (deep packet inspection, per-flow decisions) is delegated to
sandboxed [Luau](https://luau.org) scripts running in a privilege-separated,
seccomp'd worker, with the resulting verdicts cached in the fast path.

The design goal is a firewall whose configuration language is the whole truth:
every construct the DSL accepts is enforced in the kernel, or it is a hard
error at load time. There are no compiled-but-ignored features.

> **Status:** `1.0.0`. The DSL, the eBPF XDP+TC dataplane (ABI v11), routing,
> IPv4 NAT, zero-trust default-deny, `inspect`, `monitor`/`stats --prom`/`flows`,
> canary deploy, domain sets, and security hardening are implemented and covered
> by unit, functional, and soak tests. Release history is in
> [`CHANGELOG.md`](CHANGELOG.md).

---

## Contents

- [Key features](#key-features)
- [Requirements](#requirements)
- [Building](#building)
- [Quick start](#quick-start)
- [CLI summary](#cli-summary)
- [The configuration language](#the-configuration-language)
- [Luau inspection](#luau-inspection)
- [Security model](#security-model)
- [Observability](#observability)
- [Testing](#testing)
- [Documentation](#documentation)

---

## Key features

| Feature | What it means |
|---|---|
| **In-kernel enforcement** | One generic XDP program on ingress and one TC program on egress, both driven by maps. No per-rule code generation, no userspace in the packet path. |
| **Declarative DSL** | `*.fw` files: sets, macros, chains, rulesets with multiple inheritance, routesets. Deliberately Turing-incomplete — no loops, no functions in conditions — so a valid file always compiles to exactly the same IR. |
| **Luau `inspect` slow path** | A rule can defer its verdict to a Luau function named after the rule. The function is compiled to native code (Luau CodeGen, optimization level 2) and runs under a CPU budget in a worker with no capabilities. |
| **Verdict cache** | Slow-path verdicts are cached in an LRU map keyed by the 5-tuple **plus the attachment site** (ifindex, hook), with a per-rule TTL. The slow path runs once per flow, not once per packet, and a verdict learned on one interface is never served on another. |
| **Atomic reload** | Two map generations; a reload builds the inactive one and swaps it with a single write. In-flight inspections are interrupted, cached verdicts of the old generation are invalidated by an epoch bump, and `rollback` re-deploys a stored IR without ever re-reading the `.fw` files. |
| **Routeset forwarding** | Routes are evaluated *before* the chains, on the routeset's arrival interfaces. The first match marks the packet (output interface + next hop) without stopping evaluation; an accept verdict then redirects it (`bpf_fib_lookup` + L2 rewrite + `bpf_redirect`). A drop never redirects. |
| **Zero-trust default-deny** | `default drop;` closes every (interface, hook) that has no chain, and each chain's mandatory `policy` closes what its rules do not allow. |
| **Privilege separation** | `lfwalld` keeps only `CAP_BPF`, `CAP_NET_ADMIN` and `CAP_PERFMON` and never executes Luau. Inspection workers run as an unprivileged user with no capabilities, `no_new_privs` and a two-level seccomp filter. |
| **Fail-closed by construction** | Malformed packets are dropped, not passed; `on-miss` defaults to `drop`; a saturated `conns` table fails closed; the BPF object is integrity-checked before load. |
| **Observability** | `lfwall monitor` streams structured events, `lfwall stats` reports per-rule counters and ring-buffer losses, and `lfwalld` exports to syslog (RFC 5424) and/or a rotating JSONL file. |

---

## Requirements

- Linux with eBPF support (XDP + TC). The BPF program is built with
  `-mcpu=v3`, so **kernel ≥ 5.12** is required for the atomic operations used
  by the rate limiters.
- A C++26 compiler and standard library (the project is developed with GCC 16
  and Clang 23; older toolchains may lack the required library support),
  CMake ≥ 4.0, Ninja.
- `clang` (to compile the BPF object), `libbpf`, `libseccomp`, `libcap`
  (development packages), `pkg-config`.
- Optional: `spdlog` (syslog/JSONL exporters in `lfwalld`), Python 3 with
  `pytest` and `scapy` (functional tests).
- Vendored as git submodules: PEGTL, argparse, Luau.

```sh
git clone --recurse-submodules <repo> lfwall
# or, in an existing checkout:
git submodule update --init --recursive
```

---

## Building

Two CMake presets are provided. Both build with `-O3 -DNDEBUG -flto`; the
`hardened` preset additionally forces `_FORTIFY_SOURCE=3` and
`_GLIBCXX_ASSERTIONS` regardless of the build type.

```sh
# Release (default hardening: PIE, full RELRO, stack protector, CET/IBT)
cmake --preset release
cmake --build --preset release

# Hardened (Release + FORTIFY_SOURCE=3 + libstdc++ assertions)
cmake --preset hardened
cmake --build --preset hardened
```

Without presets:

```sh
cmake -S . -B build -G Ninja
cmake --build build
```

Artifacts (the presets build under `build/release/`, `build/hardened/`,
etc.; the plain invocation above builds directly into `build/`):

| Path | What |
|---|---|
| `lfwall` | CLI client (thin client over the daemon socket; `check` runs locally) |
| `lfwalld` | privileged daemon: loads/attaches programs, owns the maps, serves the CLI, runs the slow path |
| `lfwall-inspect` | inspection worker (one process per worker, seccomp'd, unprivileged) |
| `lfwall.bpf.o` | the XDP/TC object loaded by `lfwalld` |

Useful CMake options: `-DLFWALL_BUILD_TESTS=OFF`, `-DLFWALL_BUILD_BPF=OFF`,
`-DLFWALL_HARDENED=ON`.

The build also defines install rules, which place the binaries at the paths
listed in [Files and paths](#files-and-paths):

```sh
cmake --install build --prefix /usr/local
```

Packaging (systemd unit, distribution packages) is deferred to a later
milestone.

---

## Quick start

### 1. A minimal ruleset

`rules.fw`:

```ruby
version 1;

set admin_nets = { 10.0.0.0/8 };

ingress on "eth0" {
    policy drop;                                  # mandatory: no implicit policy
    rule "ssh"         allow tcp from admin_nets dport 22;
    rule "web"         allow tcp dport {80, 443};
    rule "established" allow state established | related;
}

egress on "eth0" {
    policy allow;
}
```

### 2. Validate it

`check` compiles and validates the whole chain (parse → resolve → Luau binding)
and deploys nothing. It needs neither the daemon nor privileges.

```sh
$ lfwall check rules.fw
rules.fw: valid (0 warnings)
  root: root · routeset: root · script: none
  chains: 2 · rules: 4 · routes: 0 · Luau functions: 0 · sets: 1
  eth0       ingress     3 rules  policy drop     offload: prefix 0/3 (eligible 0)
  eth0       egress      1 rules  policy allow    offload: prefix 0/1 (eligible 0)
```

Exit code `0` means the configuration is deployable; `1` means it is not, with
diagnostics on stderr in the form `file:line:col — code — message`.

> Human-readable output and diagnostics are currently emitted in French; the
> samples in this README are translated for readability. Machine-readable output
> (`--json`, `--jsonl`, `--prom`) uses stable English keys.

### 3. Start the daemon and load

```sh
sudo lfwalld --bpf-object build/lfwall.bpf.o --inspect-bin build/lfwall-inspect \
     --user lfwall --group lfwall-admin &
sudo lfwall load rules.fw
```

`load` deploys atomically as a new revision and prints the revision and the
active map generation. `--dry-run` shows the diff against the active revision
instead of deploying.

`--user lfwall` requires that account to exist (`useradd --system --no-create-home
lfwall`) and is mandatory when running `lfwalld` as root with inspection
enabled. The daemon drops all capabilities except `CAP_BPF`, `CAP_NET_ADMIN`
and `CAP_PERFMON` before serving, and refuses to start if it cannot.

### 4. Inspect the state

```sh
$ lfwall status
revision 1 · generation 0 · root=root

interface  hook     loading
eth0       ingress  kernel: XDP native (drv) · nic: not supported
eth0       egress   kernel: TC · nic: not supported
```

```sh
         1  ingress@eth0 « ssh »                     packets=42 octets=3528
         2  ingress@eth0 « web »                     packets=1180 octets=1048576
         3  ingress@eth0 « established »             packets=90211 octets=118342912
         4  policy ingress@eth0                      packets=3 octets=180
         5  policy egress@eth0                       packets=0 octets=0
event ring drops: 0
```

### 5. Watch events

```sh
sudo lfwall monitor --jsonl --rule ssh
```

### 6. Tear down

```sh
sudo lfwall unload
```

### 7. Try the shipped examples

```sh
lfwall check docs/examples/rules.fw --script docs/examples/advanced.luau
lfwall check docs/examples/routeset.fw --routeset edge
```

See [`docs/examples/`](docs/examples/) for a commented zero-trust starter
(`rules.fw`), its Luau inspection script (`advanced.luau`) and a routeset
module (`routeset.fw`).

---

## CLI summary

`lfwall` is a thin client: every mutating command is sent to `lfwalld` over a
Unix socket (`/run/lfwall.sock`, override with `LFWALL_SOCKET`). Only `check`
runs locally. All commands are scriptable; `--json` produces versioned
structured output (`{"schema": 1, ...}`).

| Command | Effect |
|---|---|
| `lfwall check FILE [--root R] [--routeset RS] [--script S] [--ir] [--json]` | Compile and validate, deploy nothing. `--ir` dumps the resolved IR as JSON. |
| `lfwall load FILE [--root R] [--routeset RS] [--script S] [--dry-run] [--only IFACE] [--offload=auto\|off] [--json]` | Deploy atomically as a new revision. `--dry-run` = check + diff against the active revision. `--only IFACE` deploys a canary generation on `IFACE` only. |
| `lfwall promote` | Promote the active canary generation to all interfaces. |
| `lfwall abort` | Discard the active canary generation and restore the previous slot. |
| `lfwall reload` | Re-deploy the last loaded file with the same options. |
| `lfwall rollback [REV]` | Re-deploy the IR of a previous revision (default: the one before the active one). Never re-reads `.fw` files. |
| `lfwall unload [--force]` | Detach XDP/TC and release the maps. |
| `lfwall status [--json]` | Active revision, generation, root, and per-interface loading level (kernel / NIC offload). |
| `lfwall ruleset list \| enable NAME \| disable NAME [--json]` | List rulesets (root / active / inherited / library) or toggle an additional root. |
| `lfwall routeset list \| enable NAME \| disable NAME [--json]` | Same for routesets. |
| `lfwall set add NAME ELEM [--timeout 30s]` | Add an element (CIDR, port, or `domain <host>`) to a **dynamic** set, optionally with automatic expiry. Dynamic sets are persisted across restarts. |
| `lfwall set remove NAME ELEM` | Remove an element (`CIDR`, port, or `domain <host>`). |
| `lfwall set flush NAME` | Empty a dynamic set. |
| `lfwall monitor [--chain C] [--rule R] [--ruleset RS] [--max N] [--idle S] [--jsonl]` | Stream log and inspect events with optional rule, chain, and ruleset filters. |
| `lfwall stats [--json \| --prom]` | Per-rule and per-policy counters (packets, bytes) and event-ring losses (`--prom` outputs Prometheus text format). |
| `lfwall flows [--json] [--nat] [--proto P]` | Dump the active conntrack table (`lfw_flows`) with remaining TTLs and NAT translations. |
| `lfwall version [--json]` | lfwall version, supported DSL version, deployed revision. |

Common options: `--root` selects the root ruleset, `--routeset` the root
routeset (default: the file's implicit root), `--script` the Luau inspection
script (default: `FILE` with a `.luau` extension, if it exists).

Exit codes: `0` success, `1` error (diagnostics on stderr), `2` usage error.

Full reference: [`lfwall(8)`](docs/man/lfwall.8) and
[`lfwalld(8)`](docs/man/lfwalld.8).

---

## The configuration language

A `.fw` file is a sequence of declarations. Layout is free: only `;` ends a
declaration, so a rule may span several lines.

```ruby
version 1;

set admin_nets = { 10.0.0.0/8, 192.168.1.0/24 };
set bad_ports  = { 23, 2323, 31337 } dynamic;      # mutable at runtime, persisted
set allow_domains dynamic;                         # DNS-resolved domain allowlist (TTL/2 refresh)

ct timeouts { default 120s; tcp new 30s; tcp established 300s; udp 60s; icmp 30s; }

macro allow_service(port) {
    rule allow tcp dport port;
}

route "default" to any gateway 203.0.113.1 via "eth0";

ingress on "eth0" {
    policy drop;
    rule "mgmt-ssh" allow tcp from admin_nets dport 22;
    rule "api"      allow to domain "api.example.com" tcp dport 443 with timeout 300s;
    rule "scan"     drop tcp conns 30/s;           # temporal matcher
    rule "bf_ssh"   inspect tcp port 22 conns 10/1m with ttl 1m, limit 100/s;  # needs bf_ssh() in the .luau
    allow_service(8443);
}
```

- **Matchers**: `from`/`to` (CIDR, set, `any`), protocol names or `proto N`,
  `dport`/`sport`/`port` (number, range, list, set), `state`, `conns`
  (new-connection rate per source), `len`, `vlan`/`cvlan`, `flags`,
  `icmp type … [code …]`, `fragment`. `not` applies to a single matcher only.
- **Verdicts**: `allow`, `drop`, `inspect`, `reject` (forged RST / ICMP
  unreachable).
- **Modifiers** (`with …`): `log`, `log rate N/s`, `counter`, `ttl`, `limit`,
  `on-miss`, `timeout` (per-rule conntrack TTL), `comment`.
- **Conntrack & dynamic state**: `ct timeouts { ... }` configures global
  per-protocol/per-state conntrack TTLs; `set <name> dynamic` persists entries
  across restarts; `domain "..."` sets and inline rules resolve A/AAAA records
  and refresh at `TTL/2` (failing closed if resolution fails).
- **Composition**: `include` (spliced at parse time), `macro` (AST
  substitution), `ruleset … extends a, b` (multiple inheritance, child rules
  first, `unrule "name"` to remove an inherited rule), `routeset` (same module
  system for routing).
- **Evaluation**: routes first (mark, don't stop), then exactly one chain per
  (interface, hook), rules in merge order; the first concrete `allow`/`drop`
  wins and stops the scan; `inspect` records a candidate and lets the scan
  continue, so the slow path only runs when nothing else fired.

---

## Luau inspection

A rule with the `inspect` verdict defers its decision to a Luau function
**named exactly like the rule**, taking one `pkt` argument and returning a
boolean: `true` = drop, `false` = allow, `nil`/no return = no opinion (the
chain policy applies, plus a warning).

```lua
--!strict
function bf_ssh(pkt)
    return pkt.tcp ~= nil and pkt.tcp.flags == "SYN" and pkt.ip.src:sub(1, 3) ~= "10."
end
```

- The script must start with `--!strict`; the rule ↔ function binding is
  checked **at load time** in both directions (a rule without a function, or a
  global function without a rule, is an error — helpers must be `local`).
- `pkt` is pre-parsed by the daemon (`eth`, `ip`, `tcp`, `udp`, `icmp`, `dns`,
  `tls`, `http`, plus raw `header`/`body` buffers bounded by the ≤ 256-byte
  slice that was uploaded).
- `fw.set("name"):contains(x)` reads any set; `:add(x, ttl)` / `:remove(x)`
  work on `dynamic` sets only, and are validated by the daemon.
- `fw.log(level, msg, fields)` emits a structured log event.
- Scripts are always compiled to native code — there is no interpreted
  fallback. A platform without CodeGen support is a load-time error.

See [`docs/examples/advanced.luau`](docs/examples/advanced.luau) for a
commented example of the `pkt` shape and `fw.*` helpers.

---

## Security model

lfwall assumes the packet is hostile and the configuration is trusted.

**Privilege separation.** The daemon is split into a privileged service and
unprivileged workers:

- **`lfwalld`** starts as root, loads and attaches the programs, owns the maps,
  reads the event ring, writes the verdict cache and the dynamic sets, and
  serves the CLI. It then drops everything except `CAP_BPF`, `CAP_NET_ADMIN`
  and `CAP_PERFMON` (with `SECBIT_NOROOT` locked and the bounding set reduced),
  and it **never executes Luau**.
- **`lfwall-inspect`** workers run as a dedicated unprivileged user with no
  capabilities, `no_new_privs`, and a two-level seccomp filter: a `KILL_PROCESS`
  denylist (`open*`, `socket*`, `exec*`, `bpf`, `process_vm_*`, `userfaultfd`,
  `io_uring`, `pidfd_*`, …) plus a default-`EPERM` allowlist covering only the
  event loop. They talk to `lfwalld` over a socketpair with length-prefixed
  binary messages that the daemon validates: a compromised worker can only
  return verdicts and touch existing dynamic sets.

**Fail-closed behaviour.**

- A malformed or truncated packet is dropped, never passed.
- `on-miss` defaults to `drop`: a packet that triggers an upload is dropped
  while the daemon decides (a lost SYN is retransmitted; the slow path is never
  allowed to slow the fast path).
- A saturated `conns` table fails closed — the rule keeps protecting instead of
  silently letting new sources through.
- A worker that exceeds its CPU budget is killed and restarted; the upload
  falls back to the chain policy plus an alert.
- `reject` never forges a response on a VLAN-tagged frame (it drops instead).
- `len` is bounded by the frame actually received, never by the length the
  sender declared in the header.

**Input integrity.**

- The BPF object — the only input that contains kernel code — is hashed at
  startup and compared against `--bpf-sha256`, `LFWALL_BPF_SHA256` or a
  `SHASUMS256.txt` next to the object. A mismatch refuses to start; the
  computed hash is always logged.
- Rule files, includes and Luau scripts are opened with `openat2`
  (`RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`) and read from the same
  descriptor that was validated, so there is no stat-then-read window. When
  running as root, files writable by anyone but root are refused.
- The control socket is created `0600` and opened to a group (`0660`) only when
  `--group` names an existing group. State (`/var/lib/lfwall`) is `0700`,
  root-owned.
  > **Audit note (O35):** `lfwalld --group <grp>` grants every member of `<grp>`
  > full firewall administration over the control socket (load, unload,
  > rollback, canary promote/abort, dynamic set mutation) — this is equivalent
  > to root firewall control. Restrict `<grp>` membership accordingly.

**Kernel surface.** The XDP/TC programs are generic and map-driven; the
verifier-bounded scan is sequential by construction, and `inspect` defers
rather than calling out, so no packet ever waits on userspace.

---

## Observability

- `lfwall monitor` streams events as JSONL (or a compact text rendering), with
  `--chain`, `--rule`, and `--ruleset` filters and `--max`/`--idle` bounds.
- `lfwall stats` reports per-rule and per-policy counters (packets/bytes),
  resolved through the active revision's IR, plus event-ring losses (`--prom`
  exports Prometheus text metrics).
- `lfwall flows` dumps the active conntrack table (`--json`, `--nat`,
  `--proto`).
- `lfwalld` exports to syslog (RFC 5424, `--log-syslog udp:host:port` or
  `unix:/dev/log`) and/or a rotating JSONL file (`--log-file`).
- Logging is opt-in per rule (`with log`); everything else is visible through
  counters. A silent drop is intentional — a 10k pps scan must not fill the
  disk. `policy drop with log;` logs what falls through to the policy.

---

## Testing

```sh
# Unit tests (no privileges needed)
ctest --preset release

# Functional tests: real XDP/TC on netns + veth, requires root
sudo ctest --test-dir build/release -L functional --output-on-failure
```

The functional suite needs `pytest` and `scapy`
(`pip install -r tests/functional/requirements.txt`) and exercises the real
kernel path: filtering, routing/redirect, IPv4 NAT (SNAT/masquerade),
`inspect` end-to-end, sets, VLAN, `reject`, `monitor`/`stats`, and an attack
matrix (spoofing, fragmentation, QinQ, saturation).

---

## Files and paths

| Path | Purpose | Override |
|---|---|---|
| `/run/lfwall.sock` | control socket (`0660`, group from `--group`) | `--socket`, `LFWALL_SOCKET` |
| `/var/lib/lfwall` | persistent state and stored revisions (`0700`) | `--state-dir`, `LFWALL_STATE_DIR` |
| `/sys/fs/bpf/lfwall` | pinned maps | `--pin-dir`, `LFWALL_PIN_DIR` |
| `/usr/local/lib/lfwall/lfwall.bpf.o` | BPF object | `--bpf-object`, `LFWALL_BPF_OBJECT` |
| `/usr/local/libexec/lfwall/lfwall-inspect` | inspection worker | `--inspect-bin`, `LFWALL_INSPECT_BIN` |

`deploy/lfwall-auditd.rules` contains an auditd fragment that makes the
daemon's `bpf(2)` calls auditable (`ausearch -k lfwall-bpf`).

---

## Documentation

| Document | Content |
|---|---|
| [`CHANGELOG.md`](CHANGELOG.md) | Release notes for `1.0.0`. |
| [`AGENTS.md`](AGENTS.md) | Contributor & coding-agent guide (architecture, build presets, BPF verifier & security invariants). |
| [`docs/man/lfwall.8`](docs/man/lfwall.8) | CLI reference. |
| [`docs/man/lfwalld.8`](docs/man/lfwalld.8) | Daemon reference and privilege model. |
| [`docs/examples/`](docs/examples/) | Zero-trust starter ruleset, Luau inspection script, routeset module. |

---

## Planned post-1.0 features

The following features are intentionally out of scope for `1.0.0` and remain to
be implemented in future releases (`1.1+` / `2.0`):

- **Decrypted TLS stream inspection (`inspect stream via ssl_read|ssl_write|ktls`)**:
  uprobe and kTLS stream hooks exposing decrypted buffers to Luau (`1.0.0`
  inspects on-wire metadata such as `pkt.tls.sni` and `pkt.http.host` without
  decryption).
- **DNAT / port forwarding**: inbound destination address/port translation
  (`1.0.0` ships IPv4 SNAT and `masquerade`).
- **NIC hardware offload installation**: installing eligible rule prefixes onto
  NIC hardware via TC flower / XDP offload (`1.0.0` reports offload eligibility
  in `check` and `status`, with the kernel always enforcing).
- **Dynamic gateway MAC re-resolution**: hot-updating cached next-hop MACs when
  ARP/NDP entries change (`1.0.0` resolves gateway MACs at load time).
- **XDP-native TLS SNI / HTTP Host matchers**: fast-path DSL matchers in eBPF
  (currently handled in the Luau slow path).
- **HA / clustering**: multi-node conntrack, dynamic set, and revision state
  synchronization.
- **OTLP observability export** and **QoS / traffic shaping**.
