   lfwall — combined security & performance audit (dated HEAD a421cf1/M9 pre-NAT, CMake Debug, GCC 16.2.1 / clang 23.1.4, running kernel 7.2 per docs)

Scope & method. I read all of src/xdp/lfwall.bpf.c (1111 l), src/xdp/abi.h, the entire daemon (loader, slowpath, service, spawner, worker*, control, state, seccomp, privileges, logging*, lfwalld), the parser/sema/compiler (grammar limits, include resolution, DNF/macro expansion), the Luau layer (inspect.cpp, inspect_worker.cpp), common (json, net, parse, files, fd), CMakeLists.txt, and the functional/PoC tests. This audit slots into your own planned M5.1 ("revue vérifiée") and pre-M9 NAT work; several findings below are input to M9 (NAT changes lfw_flow semantics cited here).

Verdict up front. The privilege model is unusually good for a project at this stage (spawner-before-drop, exact-3-cap lfwalld, seccomp'd setuid Luau workers with pidfd lifecycle, bounded length-prefixed IPC, epoch-invalidated atomic map generation swap). The most serious problems are (1) a fail-open gap in the conns limiter under map saturation, (2) a verdict cache that ignores ifindex/hook (cross-interface policy confusion), (3) reject forging on VLAN-tagged frames reads/writes the wrong offsets, (4) a build/release system with zero hardening or optimization flags configured, and (5) no integrity verification of the .bpf.o load path despite current trust-scoping of all other inputs. Nothing I have verified is Critical (no remote memory corruption found); but the guarantee you have — "malformed packet ⇒ drop" (fail-closed, parse() return −1) — is real and well-tested, and that is the single most important property of a firewall. Below, unverified claims are marked [UNVERIFIED].



PART 0 — What I could not inspect (explicit non-coverage)

┌────────────────────┬───────────────────────────────────────────────────────────────────┐
│ Area               │ Status                                                            │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ Verifier           │ 71 green functional tests including QinQ, EH chains, state warts  │
│ acceptance at your │ (tests/functional/test_firewall.py) — good evidence, but I could  │
│ kernel             │ not run the suite myself (needs sudo); [UNVERIFIED at this exact  │
│                    │ tree: CONTINUE.md reports 3 possibly-flaky tests]                 │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ Throughput/latency │ Not measured in this audit; Mpps figures in §5 are estimates from │
│ numbers            │ code structure, not T-Rex/pktgen runs. The PoC harness            │
│                    │ test_poc_dos_filters.py (RTT 3× criterion) is the right start for │
│                    │ real numbers                                                      │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ perf c2c /         │ No soak data; claims about false sharing below are structural,    │
│ allocator behavior │ not measured                                                      │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ libbpf / Luau /    │ Trusted at the tags shipped; see §1.7 for the supply-chain        │
│ vendored pegtl     │ posture                                                           │
│ internals          │                                                                   │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ Offloaded XDP /    │ Documented non-goal v1; offload_eligible() exists but installs    │
│ smart NIC          │ nothing                                                           │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ GCRA formal        │ Plausibly correct by reading; a model-check (TLA+/scribble) is    │
│ correctness        │ warranted before 1.0                                              │
└────────────────────┴───────────────────────────────────────────────────────────────────┘



PART 1 — Findings table (security)

Severity 〉 preconditions are per threat actor (a) remote unauth, (b) local unprivileged, (c) CAP_BPF, (d) co-resident.

S1 — Verdict cache is keyed without ifindex/hook: cross-interface policy confusion

• Severity: High. CWE-282/CWE-863 (incorrect authorization via shared state).
• Location: src/xdp/lfwall.bpf.c:1022-1044 — struct lfw_flow_key fk = {.family, .proto, .sport, .dport, src, dst} then bpf_map_lookup_elem(&lfw_verdicts, &fk); the slow path writes with the same shape (src/daemon/slowpath.cpp:flow_key_from_event, and lfw_event in abi.h has ifindex/hook but they are not inserted into the key). Kernel lookup at lfwall.bpf.c:1038.
• Trigger: Config alpha chain on eth0 with rule inspect … allow caches verdict for 5-tuple F (epoch-valid, TTL ≤ default 30 s). A second interface eth1 (e.g. an administrator's spine, a container veth later bridged in, a new VPN iface) with a stricter policy drop and no inspect rule receives the same 5-tuple → scan yields no candidate, but the lfw_verdicts hit precedes policy → packet allowed on eth1 by a verdict earned on eth0. Also true in reverse for drops-of-record. Actor (a) exploits it purely by sending the same flow through both interfaces within TTL.
• Fix: Add ifindex/hook to lfw_flow_key (cache stays "orienté tel que vu", per slowpath.hpp comment). Bump LFW_ABI_VERSION → v8.
• Performance price: none in the kernel path — same hash lookup, key grows 5→10 bytes (one extra cache line at worst on x86: 40→48 B); LRU entry count unchanged; p99 delta ≪ 1 ns measured-class. This is one of the rare strictly-better fixes.

S2 — conns limiter silently fails OPEN when lfw_conns is saturated

• Severity: High. CWE-400 (resource exhaustion → authorization bypass).
• Location: src/xdp/lfwall.bpf.c:430-445 (conns_over): on bpf_map_update_elem(..., BPF_NOEXIST) failure (map full — LFW_MAX_CONNS_KEYS 65536, abi.h:242), tat is NULL → return 0 → FIELD(LFW_F_CONNS, …) yields no match (line 535) → the rule stops matching for the flooding (spoofed) source, and the packet falls through to the next rule/policy. This is exactly "jamais de faux positif" from your own comment (bpf.c:441-443) — but the false negative direction is attacker-drivable: actor (a) spoofs 65,536 source IPs toward any rule using conns N/s to establish connections; the table fills; all subsequent sources within other allow rules get unlimited connection establishment, defeating the anti-SYN-flood rule entirely.
• Verified second-order effect: each attacker NEW packet still does 2 lookups + 1 failed insert (cheap), so the limiter keeps costing exactly what it costs with no benefit.
• Fix options (pick one, both cheap):
   1. Fail-closed directive: compile conns rules with an explicit saturation policy flag (LFW_E_CONNS_FAIL_CLOSED), where map-full ⇒ the verdict under consideration is applied anyway (treat "over" as true). That flips semantics → attacker floods get the rule's drop, legit new sources get dropped too until GC. Cost: legitimate users see rejects under sustained flood — the same tradeoff nftables makes ("table full, dropping packet").
   2. Bounded-LOO (leaky) eviction: switch lfw_conns to PERCPU_LRU_HASH sized per-CPU and accept that counts are approximate — restores fail-closed-ish default. Cost: GCRA exactness per rule lost; retest test_d4_conns.
  ▪ Performance cost of fix: option 1 = one map-lookup-failure branch, ~0; option 2 = per-CPU maps reduce cacheline ping-pong under flood — improves p99 under attack.
• Also note the twin failure documented as intentional in the CONTINUE.md residue (lfw_flows full ⇒ new flows fail): that one is fail-closed because absent flow ⇒ state=new ⇒ default drop; keep it that way and add a test asserting it (see §7).

S3 — reject forge path misparses VLAN-tagged ingress frames (reply corruption / wrongful RST toward third parties)

• Severity: Medium. CWE-805 (buffer access with incorrect length value) / protocol confusion.
• Location: src/xdp/lfwall.bpf.c:795-980 (reject_send): all original-packet reads assume oe + 14 is the IP header (bpf.c:829-831), i.e. untagged Ethernet. parse() sets p->vlan_tags≠0 for 802.1Q/QinQ frames, but lfw_xdp (bpf.c:1086) invokes reject_send(ctx, &p, rej_kind) without a p->vlan_tags guard (forward_marked, by contrast, guards at bpf.c:703 if (p->vlan_tags) return XDP_PASS;).
• Trigger (a): attacker sends a tagged frame to a reject-verdicted service: oh points at the VLAN tag bytes; oihl4 is taken from tag TCI bits; source/dest IPs are copied from garbage/misaligned fields; an RST or ICMP error is emitted from the firewall toward a chosen IP:port derived from attacker bytes — mostly harmless reflections, but it can forge semi-valid traffic from the firewall (e.g., making the firewall appear to originate RSTs), and the RST sequence number logic (oseq+1 / oack) is computed from wrong fields.
• Fix: early-return XDP_PASS (or XDP_DROP) in reject_send when p->vlan_tags > 0 — 2 instructions; then document "reject on tagged frames = drop" or extend forging to peel tags in a later ABI (you need bpf_xdp_adjust_head anyway, which your own verifier notes forbid with variable deltas — cost of full fix is a verifier battle; the gate is free).
• Perf cost of fix: zero on the untagged path (one test), reject path unchanged for 99% of traffic.

S4 — Non-empty deploy transaction gap: kernel generation flips before attach completes; egress-attach failure can strand a "half-deployed" generation

• Severity: Medium. CWE-362 (kernel/userspace TOCTOU), fail-open window.
• Location: src/daemon/loader.cpp deploy(): step 4 (bump_epoch → write_active) at loader.cpp:~450 precedes attach_ingress/attach_egress (loader.cpp:~465-490). Two consequences:
   1. Newly-covered interfaces (from default drop, loader.cpp:~452-458) are attached after the swap: during attach_ingress/attach_egress (milliseconds; a set of syscalls per interface) those interfaces run kernel-default allow, while the new generation already declares default drop. fail-open window, exploitable by (a) only if the admin is mid-deploy — precondition: admin action + racing packets.
   2. If attach_ingress/attach_egress fails (e.g. TCX+clsact both fail — your modules_hint() case), the function returns an error after the swap: the kernel runs the new generation (ingress may be unfiltered per (1)), while state.json still names the old revision ⇒ SlowPath::refresh_snapshot declines the snapshot (slowpath.cpp:~200-230) ⇒ slow-path events during the whole period are lost (on-miss already applied ⇒ drops) and there is no automatic rollback — only an operator seeing the error and running rollback.
• Fix: (i) attach-first, swap-second where the program allows — it does: the XDP/TC programs read lfw_active per packet, so attaching the unarmed slots' program earlier is safe; after all attaches succeed, do bump_epoch + write_active as the last two writes. (ii) On any attach failure post-swap, auto-switch_to(previous) (you already have switch_to with full validation, loader.cpp:~350).
• Perf cost: none at steady state; deploy latency +2 syscalls/iface.

S5 — .bpf.o load path has no integrity verification

• Severity: Medium. CWE-494 (download of code without integrity check), CWE-379.
• Location: src/daemon/loader.cpp:599-625 (open()): bpf_object__open_mem(elf_.data(), …) over bytes read pre-drop from --bpf-object/LFWALL_BPF_OBJECT (lfwalld.cpp:~90-96, default_bpf_object() uses the environment variable first, loader.cpp:65-70). Nothing verifies a hash sig, reproducible-build digest, or even that the source dir is root-owned (SPEC 3.4 as you drafted it — pin objects, verify). Everything else in the daemon re-reads files only after untrusted_reason() (src/common/files.cpp:11-63, enforced via service.cpp:compile_request, parser.cpp:load), but the one artifact that contains kernel code is accepted on trust.
• Trigger (b)/(d): any actor able to write the object path (or the directory between startup reads) injects a malicious XDP/TC program that the cap-dropped daemon then loads with its CAP_BPF. On the default install path (/usr/local/lib/lfwall/, root 0755) preconditions are strong, but the env-var path and package-manager-upgrade races are real.
• Fix: ship SHASUMS256.txt (or detached sig) verifying at startup; fail-closed on mismatch; per-SPEC 3.4 keep verifier logs from every load. Also validate section/relocation counts — the libbpf ELF heap overflow (CVE-2025-29481) class is fully in scope once objects can come from anywhere.
• Perf cost of fix: startup-only (one SHA-256 over ~10-50 KB object); zero hot-path impact.

S6 — TOCTOU in config/script trust check: stat-then-ifstream read with no post-open fstat

• Severity: Medium (worst case), requires privileged co-resident or admin-config error. CWE-367.
• Location: src/common/files.cpp untrusted_reason() does ::stat(p) on the resolved target, then the caller (parser.cpp:Session::load, over parser.cpp:152-172) reads with std::ifstream (files.cpp:5-13) — two independent opens. The code's own comment admits it (files.cpp:~52 "Note TOCTOU"). Additionally build_snapshot() re-reads the .luau script every epoch refresh without re-running untrusted_reason (src/daemon/slowpath.cpp:~95-125 build_snapshot → luau::load_script): the ownership gate runs only once at load time, so a later chmod/chown on the script dir would be honored by nobody until the next full load. The file system could silently swap the file the daemon keeps re-executing.
• Fix: replace parse-path loads with openat2(..., RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS) from the including file's dir + fstat on the open fd + read from that fd; in build_snapshot, run the same openat2 path and refuse if any ancestor became writable.
• Perf cost of fix: a handful of syscalls at load/reload/delete only (control plane); zero dataplane impact.

S7 — unload's strict second pass detaches foreign XDP programs

• Severity: Medium (integrity/ops). CWE-460? No — better: CWE-1190-adjacent "excessive trust in ownership state".
• Location: src/daemon/loader.cpp unload(false) second pass (~line 494-510): the first pass filters by is_ours(id); the second pass (justified for lfwalld-orphelins) detaches any remaining prog id on any interface unconditionally, and then fs::remove_all(pin_root_) (loader.cpp:462).
• Trigger (b, with control-socket access): a member of the --group of the control socket (or root) issues lfwall unload; a co-resident XDP program (Cilium, another firewall, your own older instance) is torn down. Not privilege escalation (you already needed group membership), but it silently removes another product's enforcement — an availability/integrity footgun and a BPFDoor-adjacent operating hazard (an attacker who can trick the admin into unload clears a competitor's monitor too).
• Fix: second pass detaches only ids in owned_prog_ids or ids matching our prog name via bpf_prog_get_info_by_fd on a temporarily elevated context (needs the pre-drop read — ask the loader to capture at startup). Report-and-refuse for foreign ids.
• Perf cost of fix: zero (unload-path only).

S8 — fw.log() from Luau bypasses the log rate GCRA

• Severity: Medium. CWE-770 (allocation without limit), log-flood/DoS of the export path.
• Location: src/daemon/slowpath.cpp:forward_worker_log() — calls log_event(...) unconditionally, no GCRA lookup; contrast fan_out_log which applies log_gcra (slowpath.cpp:~440-470) only to kernel rule/policy events. spdlog JSONL rotating sink (16 MB × 3, logging_spdlog.cpp:~180) will rotate away, but syslog UDP is unfiltered and a worker scripting bug or hostile script (root-owned, but in a compromised admin scenario, or a naive script in a busy inspect path) can push tens of thousands of fw.log lines/second (worker budget 50 ms allows very many log calls since they are C calls, not VM opcodes — the interrupt hook only fires at GC boundaries in some Luau builds [UNVERIFIED for your Luau rev]).
• Fix: route fw.log through its own GCRA keyed by rule_id (share log_gcra, e.g. id | 0x8000_0000), and count drops.
• Perf cost of fix: one GCRA map hit per worker log line (control-plane thread); negligible.

S9 — Seccomp is a denylist for lfwall-inspect

• Severity: Medium. CWE-250 (unnecessary privileges granted within confinement).
• Location: src/daemon/seccomp.cpp:60-118 (seccomp_init(SCMP_ACT_ALLOW) then FW_DENY on ~25 syscalls). Very good deny coverage (io_uring, pidfd, exec, open*, socket creation, PROT_EXEC mmap/mprotect) — but any future kernel door (new *at variants, process_vm_*, NOT included in deny: process_vm_readv/writev, bpf() itself, userfaultfd) is open to a compromised worker. process_vm_* in particular lets a RCE'd worker read lfwalld's memory (which holds configs and the control socket path) — worth closing by name today even inside the denylist model.
• Fix (two-tier): keep the denylist, but add an allowlist pass for the worker's event-loop profile only (it needs: read/write/send/recv, poll/epoll, exit, brk/mmap(PROT_READ|WRITE), rt_sig*, gettime, SYS_futex, epoll*, recvfrom/sendto for pre-existing fds). Cost of allowlist maintenance: one CI test replaying a soak trace asserts no EPERM.
• Perf cost of fix: zero (same syscall table; filter added once at startup).

S10 — Missing startup self-audit: sysctl and capability-state disclosure

• Severity: Low (hardening). CWE-1188.
• Location: absent — nothing in lfwald.cpp/privileges.cpp reads kernel.unprivileged_bpf_disabled / net.core.bpf_jit_harden at startup, and no bpf() syscall auditd rules are proposed. Similarly, larınaHelp nothing warns when CAP_SYS_RESOURCE-capable RLIMIT_MEMLOCK=∞ (lfwalld.cpp:~200) creates unprivileged-triggerable kernel-memory pressure through lfw_flows/lfw_conns fill (S2's twin: 262 144 × ~120 B + 65 536 × ~50 B ≈ 35 MB — leaked on attacker demand).
• Fix: per SPEC 1.6/1.8 plan: log once with machine-readable fields; refuse/warn when unprivileged_bpf_disabled != 2 (users can then load probe programs against your maps — see threat (c)/(d)); document minimum kernel for JIT-harden fixes; ship an auditd fragment for -S bpf -a always,exit and for the control socket.
• Perf cost: zero startup-only.

S11 — Fragmented-packet policy inconsistency on non-initial fragments (documented, worth a defect decision)

• Severity: Low→Medium. CWE-697 (incorrect comparison policy on fragments).
• Location: parse() IPv4/IPv6 (lfwall.bpf.c:265-268, 297-306): non-initial fragments return ports 0 and (TCP) classify invalid. Consequence: UDP flows will lose non-initial fragments whenever the policy relies on state (established): reverse-direction fragments classify as new on a policy drop/state established allow config → silent breakage (fail-closed but functional bug; also a cheap way for an attacker to produce asymmetric logs). For IPv6 with IPPROTO_FRAGMENT first, MIME behavior is p->proto = NH(frag) (bpf.c:298-305), which for off≠0 sets proto correctly for the innermost NH but if that NH is yet another ext header you get proto = ext-header-number, odd but rare.
• Fix: make non-initial fragments fall into a state bucket you call related/fragment, and either (i) reassemble-free policy fragments as drop unless a fragment any rule explicitly allows (nftables default-style), or (ii) key fragments by (src,dst,id) for the first 8-byte flow id — option (ii) costs one more map. Document which.
• Perf cost: option (i) zero; option (ii) one LRU lookup on fragments only.

S12 — S13 — S14 (perf class, see PART 2):

p->len trusts attacker-controlled tot_len/wraps for IPv6 jumbograms (bpf.c:264/277 — payload_len + 40 in __u16 wraps for payload 65535), and LFW_F_LEN rules match on a lie. Low (CWE-190-class in the matcher). Also ICMP inner quoting (parse_inner, bpf.c:229-258) does not walk IPv6 EH in the cited header — an attacker can shape the inner tuple so state=related doesn't resolve (fail-closed direction; concur with the comment). Last: count()/per-CPU lfw_stats may undercount under a creation race (bpf.c:565-572) — observability only.



PART 2 — Threat model (what the firewall defends and assumes)

Defends: filtering of IPv4/v6 unicast traffic at ingress (XDP drv/skb on all covered non-lo interfaces), egress via TCX/classic-egress, routing enforcement in-kernel from routeset (bpf bpf_fib_lookup + L2 rewrite), stateful new/established/related/invalid, GCRA rate-limits limit and conns, dynamic sets, an inspect slow path with per-flow verdict cache, and full atomic reload (epoch + generation double-buffer with rollback). Assumes: the kernel ≥ 6.6 (TCX) / verifier is correct (do not read as guaranteed, see §1.6 plan), /sys/fs/bpf is private to root (no post-install chmod enforcement seen in code [UNVERIFIED: no code touches map permissions — rely on umask/bpffs defaults]), the admin who owns /etc/lfwall/*.fw and --group of /run/lfwall.sock are trusted principals, and kernel sysctls kernel.unprivileged_bpf_disabled=2, randomize_va_space=2, and hardened JIT compiled in — none of which you currently check (finding S10).

┌─────────────┬────────────────────────┬────────────────────────────┬────────────────────┐
│ Actor       │ Caps                   │ Realistic capabilities     │ Residual           │
│             │                        │ against lfwall today       │ mitigations to add │
├─────────────┼────────────────────────┼────────────────────────────┼────────────────────┤
│ (a) Remote  │ none                   │ Everything in lfwall.bpf.c │ S1-S3 fixes;       │
│ unauth      │                        │ reachable per-packet.      │ per-src NEW-flow   │
│             │                        │ Malformed ⇒ parse fail ⇒   │ cap in kernel (one │
│             │                        │ XDP_DROP (fail-closed,     │ lfw_flows shadow   │
│             │                        │ both hooks; ARP passes by  │ counter per        │
│             │                        │ design). Findings S1       │ (chain,src) —      │
│             │                        │ (cross-iface cache         │ costs a second     │
│             │                        │ confusion), S2 (conns      │ hash lookup on new │
│             │                        │ fail-open), S3             │ only, ~2-4 % p99,  │
│             │                        │ (RST-on-tagged), S13 (len  │ my estimate        │
│             │                        │ lie), S11 (fragment        │ [UNMEASURED]); log │
│             │                        │ policy), plus flood-based  │ rate GCRA          │
│             │                        │ map-fill DoS (lfw_flows    │ everywhere.        │
│             │                        │ 262k entries ⇒             │                    │
│             │                        │ new-connection DoS for     │                    │
│             │                        │ state-dependent configs;   │                    │
│             │                        │ ring-buffer flood ⇒        │                    │
│             │                        │ monitor starvation,        │                    │
│             │                        │ bounded & counted at       │                    │
│             │                        │ lfw_ring_drops).           │                    │
├─────────────┼────────────────────────┼────────────────────────────┼────────────────────┤
│ (b) Local   │ none                   │ lfwall CLI is a thin       │ SO_PEERCRED        │
│ unprivilege │                        │ client; daemon socket 0600 │ allowlist in       │
│ d           │                        │ (-umask 0177 bind,         │ addition to FS     │
│             │                        │ lfwalld.cpp:~140-165) → no │ perms; per-client  │
│             │                        │ ops without group/root.    │ rate/size budget;  │
│             │                        │ check can parse any        │ move privileged    │
│             │                        │ readable file with trust   │ ops off the same   │
│             │                        │ gates off (by design,      │ accept thread      │
│             │                        │ non-root:                  │ (http of M5).      │
│             │                        │ service.cpp:compile_reques │                    │
│             │                        │ t gates only on            │                    │
│             │                        │ geteuid()==0). Attacks:    │                    │
│             │                        │ fuzz the parser (include   │                    │
│             │                        │ traversal is bounded by    │                    │
│             │                        │ trusted_files_only when    │                    │
│             │                        │ root; max_include_depth,   │                    │
│             │                        │ nesting 64, macros 8, DNF  │                    │
│             │                        │ 64, sets 65536,            │                    │
│             │                        │ rules/chain 4096 — all     │                    │
│             │                        │ enforced pre-compile,      │                    │
│             │                        │ resolver.hpp:23-25,        │                    │
│             │                        │ parser.hpp:16-19), spam    │                    │
│             │                        │ control socket (5 s        │                    │
│             │                        │ SO_TIMEOUT, single-stream  │                    │
│             │                        │ accept thread — serializes │                    │
│             │                        │ requests w/ dispatch_mu: a │                    │
│             │                        │ slow client delays other   │                    │
│             │                        │ control clients, a modest  │                    │
│             │                        │ DoS). No privesc path      │                    │
│             │                        │ found: no exec, no shell,  │                    │
│             │                        │ no format-string surface   │                    │
│             │                        │ (all                       │                    │
│             │                        │ std::print/std::format     │                    │
│             │                        │ with "{}"), no NaN in      │                    │
│             │                        │ numeric parse paths        │                    │
│             │                        │ (parse_uint only).         │                    │
├─────────────┼────────────────────────┼────────────────────────────┼────────────────────┤
│ (c) Local   │ BPF(+NET_ADMIN/PERFMON │ Can replace/rename pinned  │ Integrity          │
│ CAP_BPF     │ )                      │ maps, decouple the         │ inventory          │
│             │                        │ generation slot, poison    │ (owned_prog_ids    │
│             │                        │ lfw_verdicts (write a      │ exists but only on │
│             │                        │ poisoned allow for ANY     │ our side; add      │
│             │                        │ 5-tuple: 262144-entry LRU, │ tamper detection:  │
│             │                        │ key forgeable [S1 makes it │ periodic bpftool   │
│             │                        │ cross-iface too]), detach  │ map dump digest of │
│             │                        │ or replace the XDP prog on │ lfw_active,        │
│             │                        │ any iface (CAP_NET_ADMIN), │ lfw_epoch,         │
│             │                        │ fill maps (BPF DoS of the  │ lfw_chains sizes + │
│             │                        │ firewall). This is the     │ 1-page entry       │
│             │                        │ Cilium/BPFDoor threat: the │ sample, alert on   │
│             │                        │ firewall itself offers an  │ change); pin map   │
│             │                        │ attacker with CAP_BPF a    │ fds once and keep  │
│             │                        │ ready-made                 │ them out of        │
│             │                        │ policy-injection primitive │ world-readable     │
│             │                        │ because verdicts and rules │ dirs (pin_dir_     │
│             │                        │ live in world-visible-ish  │ mode 0700 is       │
│             │                        │ maps keyed by guessable    │ create_directories │
│             │                        │ flow tuples.               │ default —          │
│             │                        │                            │ [UNVERIFIED] mode; │
│             │                        │                            │ set explicitly     │
│             │                        │                            │ 0700 and chown     │
│             │                        │                            │ root at startup);  │
│             │                        │                            │ alert on bpf()     │
│             │                        │                            │ loads by others    │
│             │                        │                            │ via auditd.        │
├─────────────┼────────────────────────┼────────────────────────────┼────────────────────┤
│ (d)         │ none                   │ Spectre-v1 angle: XDP      │ Startup check      │
│ Co-resident │                        │ program runs               │ (S10); keep        │
│ (side       │                        │ verifier-only-bounded on   │ lfw_verdicts       │
│ channel)    │                        │ shared cores; attacker via │ non-prealloc LRU   │
│             │                        │ unprivileged BPF (if       │ (it is LRU,        │
│             │                        │ unprivileged_bpf_disabled= │ dynamic sizes —    │
│             │                        │ 0) can race cache-priming  │ good);             │
│             │                        │ against the firewall's map │ scheduler-side:    │
│             │                        │ lookups (rule-region       │ recommend isolcpus │
│             │                        │ timing). Rule content is   │ for TX cores; do   │
│             │                        │ low-value secret (it leaks │ not co-locate      │
│             │                        │ which ports/CIDRs are      │ lfwalld with       │
│             │                        │ allowed, not keys). No     │ untrusted tenants. │
│             │                        │ session keys or other      │                    │
│             │                        │ maps' secrets exist in     │                    │
│             │                        │ this codebase [VERIFIED:   │                    │
│             │                        │ no secret-holding maps in  │                    │
│             │                        │ abi.h]. With               │                    │
│             │                        │ unprivileged_bpf_disabled= │                    │
│             │                        │ 2 the primitive            │                    │
│             │                        │ disappears; JIT hardening  │                    │
│             │                        │ (bpf_jit_harden=2) blocks  │                    │
│             │                        │ constant blinding/TI.      │                    │
│             │                        │ CVE-2026-64508-class JIT   │                    │
│             │                        │ BRPR needs a patched       │                    │
│             │                        │ kernel [UNVERIFIED:        │                    │
│             │                        │ document min kernel in     │                    │
│             │                        │ release notes, per SPEC    │                    │
│             │                        │ 3.4].                      │                    │
└─────────────┴────────────────────────┴────────────────────────────┴────────────────────┘



PART 3 — Per-map exhaustion table

┌───────────┬───────────────────┬─────────────┬───────────┬────────────┬─────────────────┐
│ Map       │ Sizing            │ Fill        │ Observed  │ Intended   │ Verdict         │
│           │                   │ trigger     │ behavior  │ judgment   │                 │
│           │                   │ (attacker?) │ in code   │            │                 │
├───────────┼───────────────────┼─────────────┼───────────┼────────────┼─────────────────┤
│ lfw_flows │ shared conntrack  │ YES —       │ ct_accept │ fail-close │ OK; add test    │
│ (HASH,    │                   │ spoofed     │ insert    │ d for      │ that full map ⇒ │
│ 262 144)  │                   │ SYNs/UDP    │ fails     │ state-depe │ no resurrect +  │
│           │                   │ matching    │ silently  │ ndent      │ counter (does   │
│           │                   │ any allow   │ (BPF_NOEX │ rules      │ not exist       │
│           │                   │ rule        │ IST,      │ (documente │ today)          │
│           │                   │             │ bpf.c:423 │ d, yours)  │                 │
│           │                   │             │ ); packet │            │                 │
│           │                   │             │ re-classi │            │                 │
│           │                   │             │ fies new  │            │                 │
│           │                   │             │ each time │            │                 │
├───────────┼───────────────────┼─────────────┼───────────┼────────────┼─────────────────┤
│ lfw_conns │ per (rule,src)    │ YES — any   │ insert    │ should be  │ Fix (S2). HIGH  │
│ (HASH, 65 │ GCRA TAT          │ NEW packet  │ fails ⇒   │ fail-close │                 │
│ 536)      │                   │ passing     │ matcher   │ d (should  │                 │
│           │                   │ entry match │ returns 0 │ keep rule  │                 │
│           │                   │             │ ⇒ rule    │ verdict    │                 │
│           │                   │             │ "not      │ under      │                 │
│           │                   │             │ matching" │ saturation │                 │
│           │                   │             │ ⇒         │ )          │                 │
│           │                   │             │ fail-open │            │                 │
├───────────┼───────────────────┼─────────────┼───────────┼────────────┼─────────────────┤
│ lfw_verdi │ inspect verdict   │ YES — flow  │ eviction  │ documented │ OK; add test    │
│ cts (LRU, │ cache             │ hammering   │ may drop  │ : LRU ⇒    │ (test_inspect_l │
│ 262 144)  │                   │ on any      │ an active │ re-inspect │ ru_evict)       │
│           │                   │ inspect     │ flow's    │ ion,       │                 │
│           │                   │ rule        │ verdict   │ consistent │                 │
│           │                   │             │ mid-TTL   │ (epoch     │                 │
│           │                   │             │           │ invalidati │                 │
│           │                   │             │           │ on also    │                 │
│           │                   │             │           │ safe)      │                 │
├───────────┼───────────────────┼─────────────┼───────────┼────────────┼─────────────────┤
│ lfw_event │ events            │ YES —       │ reserve   │ fail-close │ OK; document +  │
│ s         │                   │ log/inspect │ fail ⇒    │ d          │ monitor         │
│ (RINGBUF, │                   │ -heavy      │ drop      │ enforcemen │                 │
│ 4 MB)     │                   │ rules       │ counted   │ t, lossy   │                 │
│           │                   │             │ in        │ logs —     │                 │
│           │                   │             │ lfw_ring_ │ canonical  │                 │
│           │                   │             │ drops     │ nf         │                 │
│           │                   │             │ (bpf.c:73 │ behavior   │                 │
│           │                   │             │ 9-744);   │ ("table    │                 │
│           │                   │             │ kernel    │ full,      │                 │
│           │                   │             │ verdict   │ dropping") │                 │
│           │                   │             │ already   │            │                 │
│           │                   │             │ applied   │            │                 │
├───────────┼───────────────────┼─────────────┼───────────┼────────────┼─────────────────┤
│ lfw_dyn_c │ D6/fw.set + CLI   │ only via    │ update    │ fail-close │ Verify compiler │
│ idrs /    │                   │ validated   │ fails ⇒   │ d if set   │ emits           │
│ lfw_dyn_p │                   │ daemon      │ set plein │ used in    │ negation-aware  │
│ orts (65  │                   │ paths       │ error;    │ drop (…)   │ behavior; add   │
│ 536)      │                   │             │ lookup    │ via        │ summary to SPEC │
│           │                   │             │ miss ⇒    │ negation   │ 3.4 (currently  │
│           │                   │             │ not-in-se │ (e.g. not  │ [UNDOCUMENTED]) │
│           │                   │             │ t         │ src @allow │                 │
│           │                   │             │           │ constructi │                 │
│           │                   │             │           │ on         │                 │
│           │                   │             │           │ preserves  │                 │
│           │                   │             │           │ fail-close │                 │
│           │                   │             │           │ d);        │                 │
│           │                   │             │           │ fail-open  │                 │
│           │                   │             │           │ if used    │                 │
│           │                   │             │           │ directly   │                 │
│           │                   │             │           │ as a       │                 │
│           │                   │             │           │ deny-set   │                 │
│           │                   │             │           │ absence    │                 │
│           │                   │             │           │ check      │                 │
├───────────┼───────────────────┼─────────────┼───────────┼────────────┼─────────────────┤
│ lfw_cidrs │ sized to content  │ admin       │ deploy    │ fail-close │ OK              │
│ (per-gen  │ at each reload,   │ config      │ errors    │ d (config  │                 │
│ LPM) /    │ checked by        │ load-time   │ before    │ never      │                 │
│ lfw_ports │ MapImage::overflo │ only        │ any swap  │ half-appli │                 │
│ /         │ ws()              │             │           │ ed —       │                 │
│ lfw_entri │ (compiler/maps.cp │             │           │ modulo S4) │                 │
│ es /      │ p:285-300)        │             │           │            │                 │
│ lfw_chain │ against ABI       │             │           │            │                 │
│ s /       │ maxima; deploy    │             │           │            │                 │
│ lfw_route │ rejects overflows │             │           │            │                 │
│ s /       │                   │             │           │            │                 │
│ lfw_limit │                   │             │           │            │                 │
│ s         │                   │             │           │            │                 │
├───────────┼───────────────────┼─────────────┼───────────┼────────────┼─────────────────┤
│ lfw_bucke │ bounded by config │ no          │ bucket    │ fail-open  │ OK              │
│ ts        │                   │             │ slots     │ once,      │                 │
│ (ARRAY,   │                   │             │ absent ⇒  │ compile-ti │                 │
│ LFW_MAX_B │                   │             │ take_toke │ me         │                 │
│ UCKETS) / │                   │             │ n returns │ impossible │                 │
│ lfw_stats │                   │             │ 1         │            │                 │
│ (per-CPU  │                   │             │ (unlimite │            │                 │
│ HASH)     │                   │             │ d) only   │            │                 │
│           │                   │             │ if limit  │            │                 │
│           │                   │             │ table     │            │                 │
│           │                   │             │ malformed │            │                 │
└───────────┴───────────────────┴─────────────┴───────────┴────────────┴─────────────────┘



PART 4 — Remote-attacker test matrix (scapy) — extend tests/functional/

Add a tests/functional/test_attack_matrix.py (conftest has the netns topology; negative tests use the agent("flood", …) pattern from agent.py which avoids the E2BIG pitfall). Verified today, good starting points: test_ipv6_extension_headers_do_not_bypass, test_qinq_is_filtered, test_fragment_matcher, test_invalid_tcp_dropped, test_spoofed_source (test_firewall.py:582,594,605,692,748).

┌───┬───────────────────────┬───────────────────────────────────────────┬────────────────┐
│ # │ Vector                │ Scapy sketch                              │ Assert         │
├───┼───────────────────────┼───────────────────────────────────────────┼────────────────┤
│ A │ Truncated IPv6 +      │ IPv6(src=...,                             │ XDP tribunal:  │
│ 1 │ Hop-by-Hop claiming   │ dst=...)/IPv6ExtHdrHopByHop(nh=0)/IPv6Ext │ drop + counter │
│   │ an infinite header    │ HdrRouting(nh=0)/... then raw()[:54]      │ increments, no │
│   │ chain (0 repeats      │                                           │ pass           │
│   │ until frames end)     │                                           │                │
├───┼───────────────────────┼───────────────────────────────────────────┼────────────────┤
│ A │ Verified-divergent:   │ tcp dport 53 must NOT match; fragment     │ no crash, drop │
│ 2 │ IPv6(dst)/IPv6ExtHdrF │ matches; no RST to third party            │ per S11        │
│   │ ragment(off=8, nh=17) │                                           │ decision       │
│   │ + UDP body            │                                           │                │
├───┼───────────────────────┼───────────────────────────────────────────┼────────────────┤
│ A │ AH length lie (ext[1] │ IPv6()/IPv6ExtHdrDestOpt()/IPv6ExtHdrAH(n │ drop (parse    │
│ 3 │ = 255 ⇒ 1028 B        │ h=6, len=255)/raw(b'A'*10)                │ aborts), never │
│   │ claimed) inside a     │                                           │ a match on     │
│   │ 60-byte frame         │                                           │ garbage L4     │
├───┼───────────────────────┼───────────────────────────────────────────┼────────────────┤
│ A │ ICMPv6 error quoting  │ IPv6()/ICMPv6DestUnreach()/IPv6()/IPv6Ext │ state related  │
│ 4 │ ext-header inner      │ HdrHopByHop(nh=6)/TCP(...)                │ requires TRUE  │
│   │ (CVE-2026-46244       │                                           │ inner 5-tuple: │
│   │ analog)               │                                           │ assert not     │
│   │                       │                                           │ classified     │
│   │                       │                                           │ related for    │
│   │                       │                                           │ ext-headered   │
│   │                       │                                           │ inner          │
│   │                       │                                           │ (document      │
│   │                       │                                           │ current        │
│   │                       │                                           │ fail-closed    │
│   │                       │                                           │ behavior) —    │
│   │                       │                                           │ codifies the   │
│   │                       │                                           │ parse_inner    │
│   │                       │                                           │ decision       │
├───┼───────────────────────┼───────────────────────────────────────────┼────────────────┤
│ A │ SACK/misaligned TCP   │ IP(src,dst)/TCP(sport, dport, flags='S',  │ no crash of    │
│ 5 │ options               │ options=[('NOP', None), ('MSS', 1440),    │ the daemon     │
│   │                       │ (30, raw¹)]) raw¹ =                       │ (bpftool/map   │
│   │                       │ b'\x01\x02\x80\x01\x02...'                │ unchanged),    │
│   │                       │                                           │ and none of    │
│   │                       │                                           │ the worker     │
│   │                       │                                           │ Luau fw.log    │
│   │                       │                                           │ paths deref    │
│   │                       │                                           │ out-of-bounds  │
│   │                       │                                           │ (worker        │
│   │                       │                                           │ tracing +      │
│   │                       │                                           │ seccomp SIGSYS │
│   │                       │                                           │ check)         │
├───┼───────────────────────┼───────────────────────────────────────────┼────────────────┤
│ A │ Fragment overlap /    │ IP(frag=0, mf=1)/TCP(seq=0) + IP(frag=1,  │ v4 non-initial │
│ 6 │ teardrop v4           │ mf=0)/IP/UDP overlapping                  │ fragment ⇒ no  │
│   │                       │                                           │ ports, state   │
│   │                       │                                           │ invalid for    │
│   │                       │                                           │ TCP — assert   │
│   │                       │                                           │ kernel drops   │
│   │                       │                                           │ per policy; no │
│   │                       │                                           │ reassembly in  │
│   │                       │                                           │ lfwall         │
│   │                       │                                           │ (correct)      │
├───┼───────────────────────┼───────────────────────────────────────────┼────────────────┤
│ A │ QinQ tagging (802.1ad │ Dot1AD(vlan=10)/Dot1Q(vlan=20)/IP/TCP(... │ today: wrong   │
│ 7 │ + 802.1Q) + reject    │ ) to a reject-ing chain                   │ offsets in     │
│   │ rule on the service   │                                           │ forged reply — │
│   │ (S3 probe!)           │                                           │ test asserts   │
│   │                       │                                           │ (a) no reply   │
│   │                       │                                           │ goes out with  │
│   │                       │                                           │ attacker-chose │
│   │                       │                                           │ n content, (b) │
│   │                       │                                           │ after S3 fix:  │
│   │                       │                                           │ drop or valid  │
│   │                       │                                           │ response only  │
│   │                       │                                           │ to on-tag path │
├───┼───────────────────────┼───────────────────────────────────────────┼────────────────┤
│ A │ tot_len lie (IP       │ IP(tot_len=65000, ihl=15)/raw(x*20)       │ len-rule count │
│ 8 │ options beyond        │                                           │ must not       │
│   │ frame), payload_len   │                                           │ match; no OOB  │
│   │ 65535 (S13)           │                                           │ read           │
├───┼───────────────────────┼───────────────────────────────────────────┼────────────────┤
│ A │ redirect loop probe   │ route eth0→eth1, delete eth1, traffic     │ verdict must   │
│ 9 │ (stale ifindex in     │ toward it                                 │ degrade to     │
│   │ lfw_routes after      │                                           │ kernel routing │
│   │ iface removal)        │                                           │ (XDP_PASS,     │
│   │                       │                                           │ forward_marked │
│   │                       │                                           │ rc!=SUCCESS) — │
│   │                       │                                           │ no crash       │
├───┼───────────────────────┼───────────────────────────────────────────┼────────────────┤
│ A │ GRO surface: LRO/GRO  │ enable GRO on veth pair, send 1-frame     │ slow path sees │
│ 1 │ on, big len + ACK+PSH │ data mount                                │ slice ≤        │
│ 0 │ merged frame to       │                                           │ LFW_SLICE_MAX  │
│   │ inspect chain         │                                           │ (size clamp at │
│   │                       │                                           │ bpf.c:757-771) │
│   │                       │                                           │ , verdict      │
│   │                       │                                           │ consistent, no │
│   │                       │                                           │ ring           │
│   │                       │                                           │ accounting     │
│   │                       │                                           │ leak           │
├───┼───────────────────────┼───────────────────────────────────────────┼────────────────┤
│ A │ SYN flood vs conns    │ 70k SYNs w/ spoofed srcs (already         │ post-fix: XDP  │
│ 1 │ rule (S2 probe)       │ possible via agent("flood", template=…))  │ drop-rate      │
│ 1 │                       │                                           │ sustained, no  │
│   │                       │                                           │ fail-open (cp. │
│   │                       │                                           │ test_poc_dos_f │
│   │                       │                                           │ ilters.py D4   │
│   │                       │                                           │ semantics)     │
└───┴───────────────────────┴───────────────────────────────────────────┴────────────────┘

Run all A1-A11 invariants twice: once in LFWALL_XDP_MODE=drv (native on veth peer) and once =skb, since offload/merge semantics differ (your CO notes about veth native/list asymmetry).



PART 5 — Performance profile

Not measured in this audit — the project has 0 benchmarks committed (.benchmarks/ exists but empty, grep confirms). Structural profile from code reading; treat numbers as estimates, to be replaced by the §2.4 measurement harness. Two real hot-path structural risks stand out and should be the first measured profile (they come straight from the DoS-on-linear-scan analysis of test_poc_dos_filters.py D1):

┌───┬──────────────────────┬──────────────────────┬──────────────┬───────────────────────┐
│ # │ Bottleneck           │ Location             │ Estimate     │ Fix & price           │
├───┼──────────────────────┼──────────────────────┼──────────────┼───────────────────────┤
│ P │ Linear route scan    │ lfwall.bpf.c:680,    │ multi-µs/pkt │ Compile-routes into   │
│ 1 │ per ingress packet — │ 1075; route_one      │ at 1 024     │ the existing          │
│   │ bpf_loop(LFW_MAX_ROU │ bpf.c:610-676        │ routes       │ lfw_cidrs LPM family  │
│   │ TES, route_one, …)   │                      │ [estimated,  │ with set-id namespace │
│   │ iterates up to 1024  │                      │ not          │ + a per-dest LRU      │
│   │ lfw_routes entries   │                      │ measured]    │ "which route matched" │
│   │ per packet even when │                      │              │ cache (mirrors        │
│   │ r.out_ifindex==0     │                      │              │ lfw_verdicts, sits    │
│   │ early-return is not  │                      │              │ off the per-packet    │
│   │ applicable: a        │                      │              │ scan), preserving     │
│   │ fully-populated      │                      │              │ "first match wins"    │
│   │ 1024-route config    │                      │              │ semantics via         │
│   │ pays 1024            │                      │              │ prefixlen ordering.   │
│   │ entry_matches()      │                      │              │ Dataplane price: ±1   │
│   │ calls (each          │                      │              │ LRU lookup on         │
│   │ potentially 2 LPM    │                      │              │ matches; side price:  │
│   │ lookups + 2 hash     │                      │              │ route matchers become │
│   │ ports + inline       │                      │              │ key-type constrained  │
│   │ compares) before the │                      │              │ (loses arbitrary      │
│   │ chains are even      │                      │              │ entry_matches         │
│   │ scanned. Consistent  │                      │              │ expressivity for      │
│   │ with your own D1     │                      │              │ routes).              │
│   │ finding for chains   │                      │              │                       │
│   │ (RTT-normalized 3×   │                      │              │                       │
│   │ criterion at 6 000   │                      │              │                       │
│   │ entries; routes      │                      │              │                       │
│   │ capped at 1 024 ⇒    │                      │              │                       │
│   │ bounded but          │                      │              │                       │
│   │ nonzero).            │                      │              │                       │
├───┼──────────────────────┼──────────────────────┼──────────────┼───────────────────────┤
│ P │ Linear chain scan of │ lfwall.bpf.c:1022 +  │ μs-class at  │ Index flatten by      │
│ 2 │ n_entries with       │ compiler/projects    │ 100k entries │ (proto, port-class):  │
│   │ per-entry map        │                      │              │ a per-chain dispatch  │
│   │ lookups — bounded by │                      │              │ table from            │
│   │ LFW_MAX_ENTRIES      │                      │              │ proto→first entry,    │
│   │ (bpf.c:1022) but     │                      │              │ and LFW_F_DPORT sets  │
│   │ each entry           │                      │              │ split into            │
│   │ potentially touches  │                      │              │ ARRAY[proto] per      │
│   │ up to 7 nested map   │                      │              │ entry ranges (your    │
│   │ families             │                      │              │ own overflows() has   │
│   │ (entry_matches       │                      │              │ room). Cost: more map │
│   │ bpf.c:495-540).      │                      │              │ memory; deploy time   │
│   │ Acceptable only      │                      │              │ grows (unmeasured,    │
│   │ because compilers    │                      │              │ config side). This is │
│   │ emit compact DNF =   │                      │              │ the "2.1"             │
│   │ set bitmap/ports and │                      │              │ recommendation: never │
│   │ most packets hit     │                      │              │ do a linear walk      │
│   │ early. For a 1       │                      │              │ where a               │
│   │ 000-entry chain and  │                      │              │ proto-prefixed hash   │
│   │ no hit: ~1 000 × 2-3 │                      │              │ exists.               │
│   │ hash lookups.        │                      │              │                       │
├───┼──────────────────────┼──────────────────────┼──────────────┼───────────────────────┤
│ P │ Inspect              │ bpf.c:1035-1048;     │ high under   │ Kernel-side per-flow  │
│ 3 │ re-escalation flood  │ slowpath.cpp:~630    │ SYN-ish      │ "inspecting"          │
│   │ — until the first    │                      │ inspect      │ tombstone: leverage   │
│   │ verdict is cached,   │                      │ traffic      │ lfw_flows (add        │
│   │ every packet of the  │                      │              │ inspect_pending bit + │
│   │ flow emits a ring    │                      │              │ timestamp, TTL 1 s)   │
│   │ event (bpf.c:1041)   │                      │              │ so only the first     │
│   │ and pending          │                      │              │ packet of each flow   │
│   │ (slowpath.cpp:536,   │                      │              │ emits. Cost: one      │
│   │ max 1 024)           │                      │              │ flow-hash lookup      │
│   │ saturates, ring      │                      │              │ already executed      │
│   │ drops counted but    │                      │              │ (ct_classify); a      │
│   │ neighbor flows lose  │                      │              │ reuse, ~0-5 ns;       │
│   │ logs too (shared     │                      │              │ reduces ring pressure │
│   │ lfw_events).         │                      │              │ massively under       │
│   │                      │                      │              │ attack.               │
├───┼──────────────────────┼──────────────────────┼──────────────┼───────────────────────┤
│ P │ bpf_skb_pull_data(sk │ bpf.c:1097-1099      │ 50-200       │ Gate: if              │
│ 4 │ b, min(len,256)) per │                      │ ns/fragment  │ skb_is_nonlinear(skb) │
│   │ egress packet —      │                      │ [estimate]   │ && skb->len < 256     │
│   │ linearizes up to 256 │                      │              │ then pull once, else  │
│   │ B on non-linear SKBs │                      │              │ skip; the parser only │
│   │ even from the second │                      │              │ needs 20+40+8 B per   │
│   │ fragment onward; on  │                      │              │ its worst path. Cost  │
│   │ GRO-merged frames    │                      │              │ of fix: a goto-free   │
│   │ the cost is          │                      │              │ condition ~5 ns;      │
│   │ proportional to      │                      │              │ gains real us under   │
│   │ number of frags.     │                      │              │ fragmented egress.    │
├───┼──────────────────────┼──────────────────────┼──────────────┼───────────────────────┤
│ P │ conns GCRA single    │ bpf.c:430-445,       │ bounded, ~   │ per-key CAS is fine;  │
│ 5 │ cacheline contention │ 549-566              │ tens of ns   │ consider              │
│   │ — lfw_conns is a     │                      │ under floods │ BPF_F_NO_COMMON_LRU-s │
│   │ shared (non-per-CPU) │                      │              │ tyle hashing plus     │
│   │ HASH: under a        │                      │              │ keeping lfw_conns     │
│   │ spoofed-source       │                      │              │ this way. Cost of     │
│   │ flood, each distinct │                      │              │ doing nothing: lower  │
│   │ key slows down with  │                      │              │ latency but same      │
│   │ cacheline misses;    │                      │              │ correctness.          │
│   │ but a single source  │                      │              │                       │
│   │ doing 10 Mpps        │                      │              │                       │
│   │ against its own key  │                      │              │                       │
│   │ does a CAS retry     │                      │              │                       │
│   │ loop (4 retries,     │                      │              │                       │
│   │ bpf.c:556-566) → up  │                      │              │                       │
│   │ to 4 atomic          │                      │              │                       │
│   │ ops/under load.      │                      │              │                       │
├───┼──────────────────────┼──────────────────────┼──────────────┼───────────────────────┤
│ P │ Debug build          │ CMakeLists.txt       │ 30-50 %      │ CMakePresets.json:    │
│ 6 │ everywhere —         │                      │ daemon CP    │ ship release (-O3     │
│   │ CMAKE_BUILD_TYPE=Deb │                      │ inflation    │ -DNDEBUG -flto=auto)  │
│   │ ug in cache; no      │                      │ [estimate,   │ + relwith hardened    │
│   │ -O2/-O3 policy, no   │                      │ common       │ (-D_GLIBCXX_ASSERTION │
│   │ PGO/LTO anywhere;    │                      │ CUDA/C++     │ S, see §6).           │
│   │ all profiling done   │                      │ reality:     │                       │
│   │ in this mode so far. │                      │ measure with │                       │
│   │                      │                      │ -pg+T-Rex]   │                       │
├───┼──────────────────────┼──────────────────────┼──────────────┼───────────────────────┤
│ P │ Daemon event fanout  │ slowpath.cpp:fan_out │ control-plan │ Cache ifindex→name    │
│ 7 │ does per-event       │ _log                 │ e, not       │ per snapshot;         │
│   │ syscalls:            │                      │ dataplane    │ pre-format wire JSON  │
│   │ if_indextoname() and │                      │              │ only for subscribed   │
│   │ alloc+format +       │                      │              │ consumers.            │
│   │ std::map lookups per │                      │              │                       │
│   │ log event per        │                      │              │                       │
│   │ subscriber           │                      │              │                       │
│   │ (fan_out_log,        │                      │              │                       │
│   │ slowpath.cpp:~380-46 │                      │              │                       │
│   │ 5); a bursty monitor │                      │              │                       │
│   │ consumer under 100k  │                      │              │                       │
│   │ events/s burns a     │                      │              │                       │
│   │ core.                │                      │              │                       │
├───┼──────────────────────┼──────────────────────┼──────────────┼───────────────────────┤
│ P │ Fix for S1 (add      │                      │              │                       │
│ 8 │ ifindex/hook into    │                      │              │                       │
│   │ verdict cache key):  │                      │              │                       │
│   │ discussed, ~free.    │                      │              │                       │
└───┴──────────────────────┴──────────────────────┴──────────────┴───────────────────────┘

Top 3 optimization candidates (after measuring): (1) P1 routes LPM+LRU, (2) P3 inspect tombstone, (3) P4 pull_data gate. Combined expected dataplane gain, from first-principles << 2× on route-heavy configs and ~1.2-1.5× on fragmented egress flood — all to be validated by the §2.4 harness, not taken on faith.



PART 6 — Prioritized remediation plan (risk-reduction per effort)

  1. Hardening build defaults + checksec gate (CMake, ~1 h): set CMAKE_BUILD_TYPE Release if unset, add per SPEC 3.2 the full flag set, and a CTest that runs checksec/readelf and fails on Partial RELRO / NX-off / missing canary. Vendored targets are SYSTEM INTERFACE — exempted, good. Effort ↓↓, risk ↓↓. (Build currently: PIE ✅, NX ✅, Partial RELRO ⚠️ (no -z now), canary only via distro defaults, no FORTIFY, no CET [VERIFIED: 5 × endbr64 = PLT stubs only].)
  2. S2 conns fail-closed (kernel + compiler, ~1 d): closes a High. Price ≈ 0 (S2 option 1).
  3. S1 verdict-cache ifindex/hook key (~½ d incl. ABI bump + tests): closes a High. Price ≈ 0.
  4. S3 reject × VLAN guard (~2 h): closes a Medium.
  5. S4 deploy attach-before-swap + auto-rollback (~1 d): closes the fail-open deploy window and gives partial-deploy safety.
  6. S5 .bpf.o SHA-256/sig + immutable install (~½ d): closes supply-chain Medium.
  7. S9 seccomp allowlist tier + close process_vm_* (~½ d).
  8. S7 unload foreign-prog guard (~2 h).
  9. S8 fw.log GCRA (~2 h).
 10. S10 sysctl audit + auditd bpf() rules + spec doc (~2 h).
 11. Perf milestones: P3 (inspect tombstone) → P4 (pull_data gate) → P1 (routes LPM) — in that order, each with a before/after benchmark commit.
 12. M9 NAT safety design check: NAT state must reuse lfw_flows and must never resurrect a flow on eviction (add an explicit "didn't we just evict an active NAT mapping" test — reuse test_epoch_increases_on_reload_and_rollback pattern).



PART 7 — Regression checklist for the 1.0 gate

Verifier gates (add to ctest):

• [ ] Every kernel change re-run under: (a) bpftool prog show instruction counts recorded per prog — assert ≤ 90 % of 1 M insns budget; (b) no #pragma unroll loop grows beyond recorded count (git diff trip-wire on lfwall.bpf.o symbol/insn summary), catch cache-footprint creep.
• [ ] LFW_MAX_SCAN currently dead in code (grep -r finds only the definition) — either enforce it as the compiler-side chain bound (your D1 upper bound) or delete it. Dead security constants must not exist.
• [ ] Both LFWALL_XDP_MODE=drv and =skb for the full functional suite, and one TCX + one clsact fallback run (already partly covered by test_route_gateway_unresolved_rejected, etc.).

Security syscalls/proc gates:

• [ ] auditd: -a always,exit -F arch=b64 -S bpf -F euid=0 -k lfwall-bpf, plus -S bpf -F a2=MAP_CREATE — CI asserts the fragment parses (auditctl -R).
• [ ] sysctl assertions unprivileged_bpf_disabled=2, bpf_jit_harden≥1 (target 2), spectre_v2 mitigations list — startup check, unit-testable.
• [ ] checksec JSON on lfwall, lfwalld, lfwall-inspect in CI: PIE ✅ / Full RELRO ✅ / NX ✅ / canary ✅ / FORTIFY ✅ (-D_FORTIFY_SOURCE=3) / CET/IBT ✅ x86_64 + PAC/BTI ✅ aarch64.
• [ ] ASan/UBSan + -stdlib=hardened matrix: _LIBCPP_HARDENING_MODE_EXTENSIVE for tests with -fno-sanitize-recover; -D_GLIBCXX_ASSERTIONS for libc++-less distro; contracts: none shipped (grep: no pre/post in tree — verify at each release, add one deliberate contract so the semantics choice never changes silently).
• [ ] -Wunsafe-buffer-usage clean under clang for src/daemon/worker_proto.cpp et al. (it is the string/span-heavy file — likely needs [[-clang::unsafe_buffer_usage]] only where Cursor provably bounds, i.e. keep it clean).

Behavioral gates: (map to the §3 matrix)

• [ ] Malformed/EH/fragment tests in matrix A1-A10 green in both hook attach modes.
• [ ] conns under flood fail-closed (S2 fix), lfw_conns no eviction of legit keys.
• [ ] Verdict cache scope (S1): flow seen on iface A cannot serve iface B within TTL.
• [ ] Full lfw_flows ⇒ new-connection test (state never resurrected from evicted entry — LRU never does this by design but HASH-based table can when a fresh key collides with a recently deleted one? [NO — HASH has no eviction at all; epochs guard the verdict cache instead. Assert this with a test: reload mid-flow, verdict-cached so fresh, flow not re-established from an old config].)
• [ ] Deploy failure mid-attach ⇒ previous generation active + state consistent (S4 fix gate).
• [ ] Perf acceptance thresholds in CI (Go Benchmark + T-Rex parcels): {mpps delta ≥ −2 % for default chain deposit width; p99 reload event-loss ≤ 2 packets under flood; ring_drops after 5-minute soak ≤ 0.01 %} — write these down as the unavoidable "slowdown tax table": each security fix that measurably reduces p99 by more than 2 ns on the validated harness must trigger a compensating optimization PR or an explicit accepted-regression note in CHANGELOG.

Documents: fold the S1-S13 IDs into ROADMAP-1.0.md M5.1 so the "verified review" closes on them, and add SPEC §9 "D21 audit posture" — notably: (i) per-map fail-open/fail-closed table (this §3, verbatim), (ii) the threat-actor matrix (this §2), (iii) the promise "per-CPU ring = wrong choice if inspect ever becomes per-CPU implicit" as a design invariant.


Closing note on severity calibration

I raise deliberately what your own prior review may have soft-peddled: S2 (conns fail-open) and S1 (cache scope) are the two findings I would block a 1.0 release on, because both convert a documented intent ("jamais d'éviction d'un client légitime", "orienté tel que vu") into an attacker-usable bypass without any special privilege, and both are one-day fixes with negligible p99 cost. Everything else is a floor you have essentially already built; what remains is mostly the release engineering you already scheduled under M5 — I would simply not let M9 (NAT) land before items 1-5 of the remediation plan, because NAT multiplies the consequences of any state-related bug (it touches both lfw_flows and packet rewriting, i.e. exactly the surface where fail-open bugs today become tomorrow's port-knock bypasses).
