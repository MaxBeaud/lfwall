// SPDX-License-Identifier: GPL-2.0
/*
 * Conntrack (`lfw_flows`) and per-source new-connection GCRA (`lfw_conns`).
 */
#ifndef LFWALL_XDP_BPF_CT_H
#define LFWALL_XDP_BPF_CT_H

#include "xdp/bpf_maps.h"
#include "xdp/bpf_parse.h"

/* Canonical 5-tuple key: endpoints ordered by (addr, port) so forward and
 * reply packets share one entry. Returns 1 if (a, ap) is the `src` endpoint. */
static __always_inline int canon(__u8 family, __u8 proto, const __u8 *a, __u16 ap, const __u8 *b, __u16 bp,
                                 struct lfw_flow_key *k) {
    int cmp = 0;
#pragma unroll
    for (int i = 0; i < 16; i++) {
        if (a[i] != b[i]) {
            cmp = a[i] < b[i] ? -1 : 1;
            break;
        }
    }
    if (!cmp)
        cmp = ap < bp ? -1 : ap > bp;
    const int fwd = cmp <= 0;
    k->family = family;
    k->proto = proto;
    k->sport = fwd ? ap : bp;
    k->dport = fwd ? bp : ap;
    __builtin_memcpy(k->src, fwd ? a : b, 16);
    __builtin_memcpy(k->dst, fwd ? b : a, 16);
    return fwd;
}

/* Fast IPv4-only canonical key builder (bytes 4..15 are zeroed). Keeps stack
 * usage and instruction count tiny in IPv4-only NAT paths. */
static __always_inline int canon4(__u8 proto, __u32 a, __u16 ap, __u32 b, __u16 bp, struct lfw_flow_key *k) {
    const __u32 ah = bpf_ntohl(a);
    const __u32 bh = bpf_ntohl(b);
    const int fwd = (ah < bh) || (ah == bh && ap <= bp);
    __builtin_memset(k, 0, sizeof(*k));
    k->family = 4;
    k->proto = proto;
    k->sport = fwd ? ap : bp;
    k->dport = fwd ? bp : ap;
    *(__u32 *)k->src = fwd ? a : b;
    *(__u32 *)k->dst = fwd ? b : a;
    return fwd;
}

/* Effective conntrack timeout (SPEC 10.4): per-flow override wins over global
 * `lfw_ct_timeouts[gen]`, which falls back to built-in constants.
 * noinline: shared across all ct_find/ct_accept call sites to keep instruction
 * count and register pressure minimal for the BPF verifier. */
/* Global (non-static) BTF function: the verifier checks it ONCE with scalar
 * args instead of re-walking it at every inlined ct_find/ct_accept call site
 * (static subprogs are re-verified per call site -> 1M insn limit). */
__attribute__((noinline)) __u64 lfw_ct_timeout_ns(__u32 timeout_s, __u32 flags, __u32 proto, __u32 gen);
__attribute__((noinline)) __u64 lfw_ct_timeout_ns(__u32 timeout_s, __u32 flags, __u32 proto, __u32 gen) {
    if (timeout_s)
        return (__u64)timeout_s * 1000000000ULL;
    const struct lfw_ct_timeouts *t = bpf_map_lookup_elem(&lfw_ct_timeouts, &gen);
    if (flags & 1) /* closing */
        return (t && t->tcp_closing_ns) ? t->tcp_closing_ns : LFW_CT_CLOSING_NS;
    if (proto == IPPROTO_TCP) {
        if (flags & 2) /* replied */
            return (t && t->tcp_established_ns) ? t->tcp_established_ns : LFW_CT_TCP_ESTABLISHED_NS;
        return (t && t->tcp_new_ns) ? t->tcp_new_ns : LFW_CT_OTHER_NS;
    }
    if (proto == IPPROTO_UDP)
        return (t && t->udp_ns) ? t->udp_ns : LFW_CT_OTHER_NS;
    if (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6)
        return (t && t->icmp_ns) ? t->icmp_ns : LFW_CT_OTHER_NS;
    return (t && t->other_ns) ? t->other_ns : LFW_CT_OTHER_NS;
}

static __always_inline __u64 ct_timeout(const struct lfw_flow *f, __u8 proto, __u32 gen) {
    return lfw_ct_timeout_ns(f->timeout_s, (f->closing ? 1U : 0U) | (f->replied ? 2U : 0U), proto, gen);
}

/* Return live flow or NULL (deleting expired entries lazily).
 * Guards `now > f->last_ns` against cross-CPU clock-skew underflow. */
static __always_inline struct lfw_flow *ct_find(struct lfw_flow_key *k, __u64 now, __u32 gen) {
    struct lfw_flow *f = bpf_map_lookup_elem(&lfw_flows, k);
    if (f && now > f->last_ns && now - f->last_ns > ct_timeout(f, k->proto, gen)) {
        bpf_map_delete_elem(&lfw_flows, k);
        return NULL;
    }
    return f;
}

/* M1 / O7: on an unreplied TCP flow, a reverse packet must carry ACK or RST
 * (blocking bare-SYN reverse bootstrap; full sequence-number validation is not
 * performed). Stateless L4 protocols (UDP/ICMP/SCTP) follow loose conntrack
 * semantics (first reverse packet transitions to ESTABLISHED, SPEC 6.2). */
static __always_inline __u8 ct_flow_state(const struct lfw_flow *f, const struct pkt *p, int fwd) {
    if (f->replied)
        return LFW_CT_ESTABLISHED;
    if (fwd != f->orig_is_a && (p->proto != IPPROTO_TCP || (p->tcp_flags & (TCPF_ACK | TCPF_RST))))
        return LFW_CT_ESTABLISHED;
    return LFW_CT_NEW;
}

/* Classify packet state (SPEC 6.2).
 *
 * For outbound packets of an already-SNAT'd IPv4 connection, `lfw_flows` is
 * keyed by the wire tuple rather than the client's original tuple. We check
 * `lfw_nat_fwd` as a hint and cross-verify liveness + ownership in `lfw_flows`
 * so subsequent client packets (e.g. TCP ACK/FIN) classify as ESTABLISHED
 * instead of INVALID, without ever resurrecting an expired NAT mapping.
 *
 * noinline: keeps flow-key scratch off lfw_xdp's stack frame. */
__attribute__((noinline)) static void ct_classify(struct pkt *p, __u64 now, __u32 gen) {
    struct lfw_flow_key k = {};
    if (p->has_inner) {
        canon(p->family, p->inner_proto, p->inner_src, p->inner_sport, p->inner_dst, p->inner_dport, &k);
        p->state = ct_find(&k, now, gen) ? LFW_CT_RELATED : LFW_CT_INVALID;
        return;
    }
    const int fwd = canon(p->family, p->proto, p->src, p->sport, p->dst, p->dport, &k);
    const struct lfw_flow *f = ct_find(&k, now, gen);
    if (f) {
        p->state = ct_flow_state(f, p, fwd);
        return;
    }
    /* Outbound SNAT hint lookup (IPv4 non-fragment only). */
    if (p->family == 4 && !p->ip_frag) {
        struct lfw_flow_key ok = {
            .family = p->family,
            .proto = p->proto,
            .sport = p->sport,
            .dport = p->dport,
        };
        __builtin_memcpy(ok.src, p->src, 16);
        __builtin_memcpy(ok.dst, p->dst, 16);
        const struct lfw_nat_fwd_val *nh = bpf_map_lookup_elem(&lfw_nat_fwd, &ok);
        if (nh) {
            const __u16 wire_dport = (p->proto == IPPROTO_ICMP && p->icmp_type == 8) ? nh->nat_sport : p->dport;
            struct lfw_flow_key wk = {};
            const int wfwd = canon(p->family, p->proto, nh->nat_ip, nh->nat_sport, p->dst, wire_dport, &wk);
            const struct lfw_flow *wf = ct_find(&wk, now, gen);
            if (wf && wf->nat && wf->nat_sport == p->sport && addr16_eq(wf->nat_src, p->src)) {
                p->state = ct_flow_state(wf, p, wfwd);
                return;
            }
            /* Stale hint: flow expired or deleted in lfw_flows -> purge hint, never resurrect. */
            bpf_map_delete_elem(&lfw_nat_fwd, &ok);
        }
    }
    if (p->proto == IPPROTO_TCP && (!(p->tcp_flags & TCPF_SYN) || (p->tcp_flags & (TCPF_ACK | TCPF_RST))))
        p->state = LFW_CT_INVALID;
    else
        p->state = LFW_CT_NEW;
}

/* Definitive accept: create or refresh the flow entry. Never called for
 * INVALID or RELATED packets. Expired entries encountered in-place are
 * cleanly reset rather than resurrecting stale state/NAT fields.
 * Per-rule `timeout_s` (SPEC 10.4) is recorded on creation and preserved across
 * subsequent refreshes by rules without an explicit timeout (timeout_s == 0).
 * noinline: keeps flow key/value scratch off lfw_xdp, lfw_tc_egress, and
 * xnat_forward stack frames (verifier 512 B combined-stack limit). */
__attribute__((noinline)) static struct lfw_flow *ct_accept(const struct pkt *p, __u64 now, __u32 gen,
                                                            __u32 timeout_s) {
    if (p->state & (LFW_CT_INVALID | LFW_CT_RELATED))
        return NULL;
    struct lfw_flow_key k = {};
    const int fwd = canon(p->family, p->proto, p->src, p->sport, p->dst, p->dport, &k);
    const __u8 closing = p->proto == IPPROTO_TCP && (p->tcp_flags & (TCPF_FIN | TCPF_RST));
    struct lfw_flow *f = bpf_map_lookup_elem(&lfw_flows, &k);
    if (f) {
        if (now > f->last_ns && now - f->last_ns > ct_timeout(f, k.proto, gen)) {
            __builtin_memset(f, 0, sizeof(*f));
            f->last_ns = now;
            f->orig_is_a = fwd;
            f->closing = closing;
            f->timeout_s = timeout_s;
            return f;
        }
        if (now > f->last_ns)
            f->last_ns = now;
        if (fwd != f->orig_is_a)
            f->replied = 1;
        if (closing)
            f->closing = 1;
        if (timeout_s && !f->timeout_s)
            f->timeout_s = timeout_s;
        return f;
    }
    const struct lfw_flow nf = {.last_ns = now, .orig_is_a = fwd, .closing = closing, .timeout_s = timeout_s};
    if (bpf_map_update_elem(&lfw_flows, &k, &nf, BPF_NOEXIST))
        return NULL; /* table full: fail-closed (SPEC 6.2) */
    return bpf_map_lookup_elem(&lfw_flows, &k);
}

/* `conns N/window`: per-(rule, src IP) GCRA over NEW flows.
 * Fail-closed under `lfw_conns` saturation (S2): failed BPF_NOEXIST insert
 * reports over-threshold so the rule keeps enforcing.
 * M6: 4-iteration CAS retry loop evaluating threshold from the committed TAT
 * (no under-counting under multi-CPU SYN sprays).
 * noinline: keeps key scratch and CAS retries off scan_one/route_one frames. */
#define LFW_CONNS_RETRIES 4

__attribute__((noinline)) static int conns_over(const struct lfw_entry *e, const struct pkt *p) {
    struct lfw_conns_key k = {.rule_id = e->rule_id, .family = p->family};
    __builtin_memcpy(k.addr, p->src, 16);
    __u64 *tat = bpf_map_lookup_elem(&lfw_conns, &k);
    if (!tat) {
        const __u64 zero = 0;
        bpf_map_update_elem(&lfw_conns, &k, &zero, BPF_NOEXIST);
        tat = bpf_map_lookup_elem(&lfw_conns, &k);
        if (!tat)
            return 1; /* table full: fail-closed (S2) */
    }
    const __u64 now = bpf_ktime_get_ns();
    const __u64 window = (__u64)e->conns_window_s * 1000000000ULL;
    const __u64 count = e->conns_count ? e->conns_count : 1;
    __u64 interval = window / count;
    if (!interval)
        interval = 1;
    if (!(p->state & LFW_CT_NEW)) {
        const __u64 cur = *(volatile __u64 *)tat;
        return cur > now && cur - now > window;
    }
#pragma unroll
    for (int i = 0; i < LFW_CONNS_RETRIES; i++) {
        const __u64 old = *(volatile __u64 *)tat;
        const __u64 next = (old > now ? old : now) + interval;
        if (__sync_val_compare_and_swap(tat, old, next) == old)
            return next > now && next - now > window;
    }
    return 1; /* extreme contention: fail-closed */
}

#endif /* LFWALL_XDP_BPF_CT_H */
