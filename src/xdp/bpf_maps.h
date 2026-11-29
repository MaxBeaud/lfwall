// SPDX-License-Identifier: GPL-2.0
/*
 * BPF map definitions shared by the XDP ingress and TC egress programs.
 * Layout and ABI contracts live in xdp/abi.h.
 */
#ifndef LFWALL_XDP_BPF_MAPS_H
#define LFWALL_XDP_BPF_MAPS_H

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#include "xdp/abi.h"

/* Active generation slot (0 or 1). Read once per packet. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} lfw_active SEC(".maps");

/* M7.5 (SPEC 10.5): per-interface canary generation override (ifindex -> gen).
 * Checked before `lfw_active[0]` so a canary generation applies only to
 * selected interfaces until `promote` or `abort`. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, LFW_MAX_CHAINS);
    __type(key, __u32);
    __type(value, __u32);
} lfw_active_if SEC(".maps");

/* Monotonic epoch: tags verdict-cache entries and events (distinct from slot). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} lfw_epoch SEC(".maps");

/* Compiled map-in-map families (SPEC 5.1): two slots per family for atomic swap. */
#define GEN_FAMILY(name, map_type, key_t, value_t, flags)                  \
    struct name##_inner {                                                  \
        __uint(type, map_type);                                            \
        __uint(max_entries, 1);                                            \
        __uint(map_flags, flags);                                          \
        __type(key, key_t);                                                \
        __type(value, value_t);                                            \
    };                                                                     \
    struct {                                                               \
        __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);                          \
        __uint(max_entries, LFW_GEN_SLOTS);                                \
        __type(key, __u32);                                                \
        __array(values, struct name##_inner);                              \
    } name SEC(".maps");

GEN_FAMILY(lfw_chains, BPF_MAP_TYPE_HASH, struct lfw_chain_key, struct lfw_chain, 0)
GEN_FAMILY(lfw_entries, BPF_MAP_TYPE_ARRAY, __u32, struct lfw_entry, LFW_INNER_ARRAY_FLAGS)
GEN_FAMILY(lfw_limits, BPF_MAP_TYPE_ARRAY, __u32, struct lfw_limit, LFW_INNER_ARRAY_FLAGS)
GEN_FAMILY(lfw_cidrs, BPF_MAP_TYPE_LPM_TRIE, struct lfw_lpm_key, __u8, LFW_INNER_LPM_FLAGS)
GEN_FAMILY(lfw_ports, BPF_MAP_TYPE_HASH, struct lfw_portmap_key, __u64, 0)
GEN_FAMILY(lfw_routes, BPF_MAP_TYPE_ARRAY, __u32, struct lfw_route, LFW_INNER_ARRAY_FLAGS)
GEN_FAMILY(lfw_route_lpm, BPF_MAP_TYPE_LPM_TRIE, struct lfw_route_lpm_key, __u32, LFW_INNER_LPM_FLAGS)

/* P1: per-generation route metadata (count, lpm_only, cacheable). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, LFW_GEN_SLOTS);
    __type(key, __u32);
    __type(value, struct lfw_route_meta);
} lfw_route_meta SEC(".maps");

/* M7.2 (SPEC 10.4): per-generation global conntrack timeouts. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, LFW_GEN_SLOTS);
    __type(key, __u32);
    __type(value, struct lfw_ct_timeouts);
} lfw_ct_timeouts SEC(".maps");

/* P1: epoch-tagged LRU route cache for policy routesets (O(1) lookup). */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, LFW_MAX_ROUTE_CACHE);
    __type(key, struct lfw_route_cache_key);
    __type(value, struct lfw_route_cache_val);
} lfw_route_cache SEC(".maps");

/* Dynamic sets (generation-independent); value = CLOCK_MONOTONIC expiry ns (0 = never). */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lfw_lpm_key);
    __type(value, __u64);
} lfw_dyn_cidrs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct lfw_port_key);
    __type(value, __u64);
} lfw_dyn_ports SEC(".maps");

/* GCRA TAT state for `limit` (shared across CPUs; per-rule global rate). */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, LFW_MAX_BUCKETS);
    __type(key, __u32);
    __type(value, __u64);
} lfw_buckets SEC(".maps");

struct counter {
    __u64 packets;
    __u64 bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(max_entries, LFW_MAX_ENTRIES + LFW_MAX_CHAINS);
    __type(key, __u32);
    __type(value, struct counter);
} lfw_stats SEC(".maps");

/* Slow-path verdict cache keyed by (5-tuple, ifindex, hook) (S1). */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 262144);
    __type(key, struct lfw_verdict_key);
    __type(value, struct lfw_cached_verdict);
} lfw_verdicts SEC(".maps");

/* Single shared event ring buffer for log and inspect uploads. */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 << 20);
} lfw_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} lfw_ring_drops SEC(".maps");

/* Conntrack table (SPEC 6.2): non-LRU HASH so spoofed floods never evict
 * established connections (fail-closed on saturation, lazy expiry on lookup).
 * Also the sole authoritative source of NAT mappings (audit PART 6 item 12). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, LFW_MAX_FLOWS);
    __type(key, struct lfw_flow_key);
    __type(value, struct lfw_flow);
} lfw_flows SEC(".maps");

/* Outbound NAT hint index: original 5-tuple (client -> server) -> wire
 * source (nat_ip, nat_sport).
 *
 * Security invariant (audit PART 6 item 12): de-NAT on ingress NEVER reads
 * this map; it reads only `lfw_flows`. Outbound `ct_classify()` and
 * `nat_pick_port()` use this only as an O(1) pointer into `lfw_flows` and
 * ALWAYS verify liveness and ownership in `lfw_flows` via `ct_find()`. */
struct lfw_nat_fwd_val {
    __u8 nat_ip[16];
    __u16 nat_sport;
    __u16 _pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, LFW_MAX_FLOWS);
    __type(key, struct lfw_flow_key);
    __type(value, struct lfw_nat_fwd_val);
} lfw_nat_fwd SEC(".maps");

/* Per-(rule, src IP) GCRA state for `conns`. Non-LRU HASH; fail-closed on
 * saturation (S2). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, LFW_MAX_CONNS_KEYS);
    __type(key, struct lfw_conns_key);
    __type(value, __u64);
} lfw_conns SEC(".maps");

/* Route mark set by the first matching route (evaluated before chains). */
struct route_mark {
    __u32 out_ifindex;
    __u32 route_id;
    __u8 gw_family; /* 0 = direct destination via FIB */
    __u8 gw[16];
    __u8 gw_mac[6];
};

/* Per-CPU scratch cell for lfw_xdp: keeps route_mark, de-NAT wire tuple,
 * FIB L2 result, and xnat_forward staging off the verifier's 512 B call-chain
 * stack budget. XDP runs in non-preemptible softirq per CPU. */
struct lfw_mark {
    struct route_mark rm;
    __u8 wire_dst[16];
    __u16 wire_dport;
    __u8 smac[6];
    __u8 dmac[6];
    __u64 now;
    __u32 gen;
    __u32 timeout_s;
    __u8 rej_kind;
    __u8 d;
    __u8 dnat;
    __u8 orig_src[16];
    __u16 orig_sport;
    __u16 orig_dport;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct lfw_mark);
} lfw_mark SEC(".maps");

#endif /* LFWALL_XDP_BPF_MAPS_H */
