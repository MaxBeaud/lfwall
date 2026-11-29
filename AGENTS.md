# AGENTS.md — Contributor & Agent Guide for `lfwall`

**lfwall** (`1.0.0`, BPF ABI v11) is a declarative Linux router-firewall built on eBPF (XDP ingress + TC egress) with native-compiled Luau (`--!strict`, CodeGen opt-2) slow-path inspection running in privilege-separated, seccomp-confined workers.

---

## Repository Layout

| Path | Responsibility |
|---|---|
| `src/parser/` | PEGTL grammar (`grammar.hpp`), AST (`ast.hpp`), parser + `include` / `macro` handling (`parser.cpp`). |
| `src/sema/` | Semantic resolver (`resolver.cpp`): ruleset/routeset inheritance, DNF expansion, `closest_match` diagnostics. |
| `src/ir/` | Intermediate representation (`ir.hpp`, `ir.cpp`) and JSON codec for stored revisions. |
| `src/compiler/` | IR → BPF map image compiler (`maps.hpp`, `maps.cpp`): DNF entries, LPM route trie (P1), GCRA limits, deterministic dynamic set IDs. |
| `src/xdp/` | Shared C/C++ ABI (`abi.h`), BPF maps (`bpf_maps.h`), modular dataplane (`bpf_parse.h`, `bpf_ct.h`, `bpf_nat.h`, `bpf_route.h`, `bpf_reject.h`, `lfwall.bpf.c`). |
| `src/luau/` | Sandboxed Luau inspector (`inspect.hpp`, `inspect.cpp`): `pkt` dissection (L2–L4, DNS, TLS SNI, HTTP Host), `fw.set()`, `fw.log()`. |
| `src/daemon/` | `lfwalld` daemon, `BpfLoader`, `Service`, control socket protocol, `Store` (`state.json`, `dyn_sets.json`), `DnsRefresher`, `SlowPath`, `Spawner`, two-tier `seccomp`, `lfwall-inspect` worker. |
| `src/cli/` | `lfwall` thin CLI client (`main.cpp`). |
| `tests/` | Unit tests (`main.cpp`), build/security gates (`checksec.py`, `bpf_insn_budget.py`), and root netns/veth functional suite (`tests/functional/`). |
| `docs/` | Man pages (`docs/man/lfwall.8`, `docs/man/lfwalld.8`) and example configs (`docs/examples/`). |

---

## Build & Verification Gates

> **Memory constraint:** On a 30 GiB host, **never run concurrent CMake preset builds**. Build **one preset at a time with `-j 4`**.

```bash
# 1. Release build + unit, checksec, BPF budget, and sanitizer-unit gates
cmake --build --preset release -j 4 && ctest --preset release --output-on-failure

# 2. ASan + UBSan + hardened libstdc++
cmake --build --preset sanitize-hardened -j 4 && ctest --preset sanitize-hardened --output-on-failure

# 3. Clang -Werror=unsafe-buffer-usage (must compile with 0 errors)
cmake --build --preset unsafe-buffer -j 4
```

### Root Functional Suite (125 tests, real XDP/TC over netns + veth)

```bash
sudo env \
  LFWALL_BIN=build/release/lfwall \
  LFWALLD_BIN=build/release/lfwalld \
  LFWALL_BPF_OBJECT=build/release/lfwall.bpf.o \
  LFWALL_INSPECT_BIN=build/release/lfwall-inspect \
  .venv/bin/python -m pytest tests/functional/ -v -q -n 32
```

---

## Hard Engineering & Security Invariants

1. **BPF Verifier Discipline (`src/xdp/`):**
   - Compiled with `clang -target bpf -mcpu=v3`.
   - Combined call-chain stack must stay **≤ 512 B** (non-leaf frames rounded to 32 B multiples) with **0 misaligned stack accesses**. Always verify with `llvm-objdump -d build/release/lfwall.bpf.o`.
   - Use global (non-static) BTF helper functions with scalar arguments (`lfw_ct_timeout_ns`, `lfw_in_port_set`, `lfw_take_token`, `lfw_count`) when avoiding verifier instruction blowups.
   - Update `BASELINE` in `tests/bpf_insn_budget.py` intentionally whenever BPF instruction counts grow; never disable the gate.
   - Any incompatible BPF map layout change **must** bump `LFW_ABI_VERSION` in `src/xdp/abi.h`.
2. **Clang `-Werror=unsafe-buffer-usage`:**
   - Avoid `std::memcpy`, `std::memcmp`, `std::strcmp`, and 2-arg `std::span{ptr, n}` in C++ code; prefer `std::bit_cast`, `std::ranges::copy`, `std::string_view`, `.first(n)` / `.subspan(...)`, and explicit `static_cast` for narrowing.
   - Only wrap unavoidable C kernel/libbpf/netlink macros in scoped `#pragma clang unsafe_buffer_usage begin/end` with a bounds comment.
3. **Fail-Closed & Privilege Separation:**
   - `lfw_flows` and `lfw_conns` must remain **non-LRU `BPF_MAP_TYPE_HASH`** (spoofed floods must never evict established connections or bypass `conns` rules).
   - `lfwall-inspect` must **never** link `spdlog` or ASan, must always run as a non-root `--user` when `lfwalld` runs as root, and must keep its two-tier seccomp filter (`lock_down()` KILL denylist + `apply_worker_allowlist()` default-`EPERM` allowlist with restricted `fcntl` and no `ioctl`).
   - `lfwalld` acquires an exclusive `flock` PID lock (`lfwalld.pid.lock`) before unlinking its control socket, verifies BPF SHA-256 before dropping capabilities, and drops to `CAP_BPF` + `CAP_NET_ADMIN` + `CAP_PERFMON` before spawning threads.
   - Never introduce compiled-but-ignored DSL constructs: every accepted construct must enforce in the kernel or be a hard load-time error.
4. **Testing & Style:**
   - Write new code comments, diagnostics, and tests in English without breaking existing French assertions in `tests/main.cpp` or `tests/functional/`.
   - Keep `tests/functional/` `sniffed()` capture windows ≥ 3.5 s (or prefer stdlib `tcp_connect`/`udp_query`) so `scapy` subprocess imports never race under `pytest -n 32`.

---

## Post-1.0 Backlog

Planned post-1.0 features (decrypted TLS stream inspection via uprobe/kTLS, DNAT, NIC offload installation, dynamic gateway MAC re-resolution, XDP-native SNI/HTTP matchers, HA/clustering, OTLP, QoS) are tracked in [`README.md`](README.md#planned-post-10-features).
