# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-11-28

First production release of **lfwall**, a Linux router-firewall built on eBPF
(XDP ingress + TC egress) with a declarative configuration language and a
privilege-separated, seccomp-confined Luau inspection slow path.

### Added

- **Declarative DSL & compiler (`*.fw`)**:
  - Sets, macros, chains, rulesets with multiple inheritance (`extends`,
    `unrule`), `routeset` forwarding, zero-trust `default drop|allow`, and
    `include` composition.
  - `rustc`-style diagnostics (`file:line:col — code — message`) with
    "did you mean...?" suggestions (`closest_match`).
- **eBPF XDP + TC dataplane (ABI v11)**:
  - Generic map-driven XDP (ingress) and TC (egress) programs with atomic
    double-buffered map generations and automatic post-swap rollback on failure.
  - Policy/LPM routing (`lfw_route_lpm`) with shadowed-prefix first-match
    preservation and epoch-tagged LRU route cache (`lfw_route_cache`, P1), plus
    a non-linear `skb` pull gate (P4).
  - IPv4 SNAT and `masquerade` NAT backed by `lfw_flows` conntrack and
    `lfw_nat_fwd` outbound hints across both XDP-redirect and TC egress (M9).
  - Active `reject` verdict (forged TCP RST and ICMP unreachable, M8),
    degrading safely to `drop` on VLAN-tagged frames (S3).
  - 802.1Q / QinQ VLAN matching (`vlan`, `cvlan`, `vlan none`, M6).
  - Configurable conntrack timeouts globally (`ct timeouts { ... }`) and per
    rule (`with timeout`, M7.2).
- **Privilege-separated Luau slow path**:
  - `lfwalld` drops to `CAP_BPF`, `CAP_NET_ADMIN`, and `CAP_PERFMON` with
    `SECBIT_NOROOT` locked; `lfwall-inspect` workers run as an unprivileged
    user (`--user`, mandatory when running as root) under `no_new_privs` and a
    two-level seccomp filter (denylist + strict allowlist).
  - `LFW_PENDING` tombstone in `lfw_verdicts` deduplicating concurrent
    slow-path uploads (P3).
  - Luau `fw.set()` for dynamic sets and `fw.log()` for structured logging.
- **Dynamic sets & domain allowlists**:
  - Dynamic set persistence across restarts (`dyn_sets.json`) with expiry
    pruning (M7.3).
  - Domain sets and inline `domain "..."` rules backed by an async RFC 1035
    UDP DNS resolver with TTL/2 refresh and fail-closed expiry (M7.4).
- **Canary deployment (M7.5)**:
  - Per-interface canary deployment via `lfwall load --only <iface>`,
    `lfwall promote`, and `lfwall abort`, backed by `lfw_active_if` (ABI v11).
- **Observability**:
  - `lfwall monitor` event streaming (`--jsonl`, `--chain`, `--rule`, `--max`,
    `--idle`).
  - `lfwall stats` per-rule/policy counters and ring-buffer drop counts,
    including Prometheus text exposition (`--prom`, M4.3).
  - `lfwall flows` conntrack table dump (`--json`, `--nat`, `--proto`, M7.1).
  - `lfwalld` RFC 5424 syslog (`--log-syslog`) and rotating JSONL
    (`--log-file`) exporters via `spdlog` (linked to `lfwalld` only).

### Security

- Closed all S1–S13 audit findings: attachment-scoped `lfw_verdicts` cache keys
  (S1), fail-closed `lfw_conns` under saturation (S2), VLAN `reject` → `drop`
  (S3), attach-first/swap-last atomic deploy with rollback (S4), mandatory BPF
  object SHA-256 verification (S5), `openat2` fd-based config loading (S6),
  ownership-tracked `unload` (S7), shared GCRA rate-limiting for `fw.log()`
  (S8), two-level seccomp filter (S9), startup sysctl self-audit + `auditd`
  fragment (S10), documented non-initial fragment policy (S11), and L3 frame
  length bounding for `len` (S13).
- Two-round security audit hardening: mandatory non-root `--user` for workers
  when `lfwalld` runs as root (H1), exclusive `lfwalld.pid.lock` (`flock`)
  before socket cleanup (O24), tightened seccomp allowlist (`fcntl`
  restrictions, `ioctl` removed), DNS TXID/question/in-bailiwick validation,
  revision-before-swap ordering, state save rollback, and `checksec` / ASan /
  UBSan / hardened build gates.
