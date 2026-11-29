// SPDX-License-Identifier: GPL-2.0
/*
 * lfwall — generic map-driven eBPF programs: XDP on ingress, TC on egress.
 *
 * Evaluation order (SPEC 3.7, 3.11, 10.2):
 *   1. Fail-closed L2/L3/L4 parse (`bpf_parse.h`).
 *   2. Conntrack classification (`bpf_ct.h`).
 *   3. Ingress de-NAT (`bpf_nat.h`) before routes and chains.
 *   4. Routeset lookup (`bpf_route.h`): first match marks egress + next-hop.
 *   5. Chain scan (`decide`): most-specific chain (ifindex -> wildcard -> default);
 *      first concrete verdict wins; first `inspect` match is saved as candidate;
 *      verdict cache (`lfw_verdicts`) checked for both candidate and `policy inspect`.
 *   6. On accept: FIB resolve + SNAT (if egress chain has NAT) + conntrack + redirect/pass.
 */
#include <linux/pkt_cls.h>

#include "xdp/bpf_maps.h"
#include "xdp/bpf_parse.h"
#include "xdp/bpf_ct.h"
#include "xdp/bpf_nat.h"
#include "xdp/bpf_route.h"
#include "xdp/bpf_reject.h"

char LICENSE[] SEC("license") = "GPL";

/* --- Matchers -------------------------------------------------------------- */

static __always_inline int in_cidr_set(__u32 gen, __u32 set_id, const struct pkt *p, const __u8 *addr, int dyn) {
    void *map = dyn ? (void *)&lfw_dyn_cidrs : bpf_map_lookup_elem(&lfw_cidrs, &gen);
    if (!map)
        return 0;
    struct lfw_lpm_key k = {};
    k.prefixlen = LFW_LPM_FIXED_BITS + (p->family == 4 ? 32 : 128);
    k.set_id = bpf_htonl(set_id);
    k.family = p->family;
    __builtin_memcpy(k.addr, addr, 16);
    void *v = bpf_map_lookup_elem(map, &k);
    if (!v)
        return 0;
    if (dyn) {
        __u64 exp = *(__u64 *)v;
        return exp == 0 || exp > bpf_ktime_get_ns();
    }
    return 1;
}

/* Global (non-static) BTF helpers: verified ONCE independently with scalar
 * arguments instead of re-walked across every caller/callback path in
 * `scan_one`, `route_one`, and `decide` (prevents BPF verifier state
 * explosion under the 1M-instruction limit). */
__attribute__((noinline)) int lfw_in_port_set(__u32 gen, __u32 set_id, __u32 port, __u32 dyn);
__attribute__((noinline)) int lfw_in_port_set(__u32 gen, __u32 set_id, __u32 port, __u32 dyn) {
    if (dyn) {
        struct lfw_port_key k = {.set_id = set_id, .port = (__u16)port};
        const __u64 *exp = bpf_map_lookup_elem(&lfw_dyn_ports, &k);
        return exp && (*exp == 0 || *exp > bpf_ktime_get_ns());
    }
    void *ports = bpf_map_lookup_elem(&lfw_ports, &gen);
    if (!ports)
        return 0;
    struct lfw_portmap_key k = {.set_id = set_id, .word = port >> 6};
    const __u64 *bits = bpf_map_lookup_elem(ports, &k);
    return bits && ((*bits >> (port & 63)) & 1);
}

#define FIELD(bit, cond)                                    \
    if (e->match_mask & (bit)) {                            \
        int ok_ = (cond);                                   \
        if (e->neg_mask & (bit))                            \
            ok_ = !ok_;                                     \
        if (!ok_)                                           \
            return 0;                                       \
    }

static __always_inline int entry_matches(const struct lfw_entry *e, const struct pkt *p, __u32 gen) {
    if ((e->match_mask & (LFW_F_SRC | LFW_F_DST)) && !p->family)
        return 0;

    FIELD(LFW_F_PROTO, p->proto == e->proto)
    FIELD(LFW_F_SRC, in_cidr_set(gen, e->src_set, p, p->src, (e->flags & LFW_E_DYN_SRC) != 0))
    FIELD(LFW_F_DST, in_cidr_set(gen, e->dst_set, p, p->dst, (e->flags & LFW_E_DYN_DST) != 0))
    FIELD(LFW_F_SPORT, e->sport_set ? lfw_in_port_set(gen, e->sport_set, p->sport, (e->flags & LFW_E_DYN_SPORT) != 0)
                                    : (p->sport >= e->sport_lo && p->sport <= e->sport_hi))
    FIELD(LFW_F_DPORT, e->dport_set ? lfw_in_port_set(gen, e->dport_set, p->dport, (e->flags & LFW_E_DYN_DPORT) != 0)
                                    : (p->dport >= e->dport_lo && p->dport <= e->dport_hi))
    FIELD(LFW_F_LEN, p->len >= e->len_lo && p->len <= e->len_hi)
    FIELD(LFW_F_STATE, (p->state & e->state_mask) != 0)
    FIELD(LFW_F_TCPFLAGS, (p->tcp_flags & e->tcp_mask) == e->tcp_value)
    FIELD(LFW_F_ICMP, p->icmp_type == e->icmp_type && (e->icmp_code == 0xFF || p->icmp_code == e->icmp_code))
    FIELD(LFW_F_FRAG, p->ip_frag)
    FIELD(LFW_F_VLAN, e->vlan_set ? lfw_in_port_set(gen, e->vlan_set, p->vlan_ids[0], 0)
                                  : (p->vlan_ids[0] >= e->vlan_lo && p->vlan_ids[0] <= e->vlan_hi))
    FIELD(LFW_F_CVLAN, e->cvlan_set ? lfw_in_port_set(gen, e->cvlan_set, p->vlan_ids[1], 0)
                                    : (p->vlan_ids[1] >= e->cvlan_lo && p->vlan_ids[1] <= e->cvlan_hi))
    /* Evaluated last: `conns` advances per-source state only when all other fields matched. */
    FIELD(LFW_F_CONNS, conns_over(e, p))
    return 1;
}

/* --- Rate limit, counters, ring buffer ------------------------------------- */

#define LFW_GCRA_RETRIES 4

__attribute__((noinline)) int lfw_take_token(__u32 rule_id, __u32 gen);
__attribute__((noinline)) int lfw_take_token(__u32 rule_id, __u32 gen) {
    void *limits = bpf_map_lookup_elem(&lfw_limits, &gen);
    if (!limits)
        return 0; /* O19: fail-closed on missing limits table */
    struct lfw_limit *l = bpf_map_lookup_elem(limits, &rule_id);
    __u64 *tat = bpf_map_lookup_elem(&lfw_buckets, &rule_id);
    if (!l || !tat)
        return 0; /* O19: fail-closed on missing limit/bucket row */
    if (!l->interval_ns)
        return 1;
    __u64 now = bpf_ktime_get_ns();
#pragma unroll
    for (int i = 0; i < LFW_GCRA_RETRIES; i++) {
        __u64 old = *(volatile __u64 *)tat;
        __u64 t = old > now ? old : now;
        if (t - now > l->tolerance_ns)
            return 0;
        if (__sync_val_compare_and_swap(tat, old, t + l->interval_ns) == old)
            return 1;
    }
    return 0;
}

static __always_inline int take_token(__u32 rule_id, __u32 gen) {
    return lfw_take_token(rule_id, gen);
}

__attribute__((noinline)) int lfw_count(__u32 id, __u32 len);
__attribute__((noinline)) int lfw_count(__u32 id, __u32 len) {
    struct counter *c = bpf_map_lookup_elem(&lfw_stats, &id);
    if (c) {
        c->packets++;
        c->bytes += len;
    } else {
        struct counter init = {1, len};
        bpf_map_update_elem(&lfw_stats, &id, &init, BPF_NOEXIST);
    }
    return 0;
}

static __always_inline void count(__u32 id, __u32 len) {
    (void)lfw_count(id, len);
}

/* `tc` is compile-time constant at every inline call site so the verifier
 * never sees XDP helpers in the TC program or vice versa.
 * Returns 1 if the event was submitted to the ring buffer, 0 on ring drop. */
static __always_inline int emit(void *ctx, const int tc, __u32 ifindex, const struct pkt *p, __u8 type, __u8 verdict,
                                __u32 rule_id, __u32 epoch) {
    /* Perf #4: type-0 log events omit the 256 B inspect slice (~4.2x ring capacity). */
    const __u64 reserve_sz = type == 1 ? sizeof(struct lfw_event) : offsetof(struct lfw_event, slice);
    struct lfw_event *ev = bpf_ringbuf_reserve(&lfw_events, reserve_sz, 0);
    if (!ev) {
        __u32 zero = 0;
        __u64 *drops = bpf_map_lookup_elem(&lfw_ring_drops, &zero);
        if (drops)
            (*drops)++;
        return 0;
    }
    ev->ts_ns = bpf_ktime_get_ns();
    ev->rule_id = rule_id;
    ev->ifindex = ifindex;
    ev->generation = epoch;
    ev->type = type;
    ev->verdict = verdict;
    ev->hook = tc ? LFW_EGRESS : LFW_INGRESS;
    ev->proto = p->proto;
    ev->family = p->family;
    __builtin_memcpy(ev->src, p->src, 16);
    __builtin_memcpy(ev->dst, p->dst, 16);
    ev->sport = p->sport;
    ev->dport = p->dport;
    ev->len = p->len > 0xFFFF ? 0xFFFF : (__u16)p->len;
    ev->slice_len = 0;
    if (type == 1) {
        __u32 n;
        if (tc) {
            n = ((struct __sk_buff *)ctx)->len;
        } else {
            struct xdp_md *x = ctx;
            n = (__u32)((void *)(long)x->data_end - (void *)(long)x->data);
        }
        if (n > LFW_SLICE_MAX)
            n = LFW_SLICE_MAX;
        _Static_assert((LFW_SLICE_MAX & (LFW_SLICE_MAX - 1)) == 0, "LFW_SLICE_MAX must be a power of 2");
        if (n > 0) {
            barrier_var(n);
            n = ((n - 1) & (LFW_SLICE_MAX - 1)) + 1;
            const long rc = tc ? bpf_skb_load_bytes(ctx, 0, ev->slice, n) : bpf_xdp_load_bytes(ctx, 0, ev->slice, n);
            if (rc == 0)
                ev->slice_len = n;
        }
    }
    bpf_ringbuf_submit(ev, 0);
    if (type == 1)
        count(LFW_STAT_UPLOAD, p->len);
    return 1;
}

/* --- Chain scan & decision ------------------------------------------------- */

struct scan {
    const struct pkt *p;
    __u32 first;
    __u32 n;
    __u32 gen;
    __s32 verdict;   /* -1 until a concrete verdict matches */
    __u32 rule_id;
    __u32 candidate; /* rule_id of first inspect match, or 0 */
    __u32 cand_ttl;
    __u32 last_rule; /* skip remaining DNF entries once a rule's limit is exhausted */
    __u32 timeout_s; /* per-rule flow timeout override (written only on return 1) */
    __u16 flags;
    __u16 cand_flags;
    __u8 rej_kind;
};

static long scan_one(__u32 i, void *arg) {
    struct scan *s = arg;
    if (i >= s->n)
        return 1;
    __u32 idx = s->first + i;
    __u32 gen = s->gen;
    void *entries = bpf_map_lookup_elem(&lfw_entries, &gen);
    if (!entries)
        return 1;
    const struct lfw_entry *e = bpf_map_lookup_elem(entries, &idx);
    if (!e)
        return 1;
    if (e->rule_id == s->last_rule)
        return 0;
    if (!entry_matches(e, s->p, gen))
        return 0;
    s->last_rule = e->rule_id;
    if ((e->flags & LFW_E_LIMIT) && !take_token(e->rule_id, gen))
        return 0;
    if (e->verdict == LFW_INSPECT) {
        if (!s->candidate) {
            s->candidate = e->rule_id;
            s->cand_flags = e->flags;
            s->cand_ttl = e->ttl_s;
        }
        return 0;
    }
    s->verdict = e->verdict;
    s->rej_kind = e->reject_kind;
    s->rule_id = e->rule_id;
    s->flags = e->flags;
    s->timeout_s = e->timeout_s;
    return 1;
}

enum decision { DECIDE_DROP = 0, DECIDE_ACCEPT = 1, DECIDE_PROVISIONAL = 2, DECIDE_REJECT = 3 };

static __always_inline enum decision accept_if(__u8 verdict) {
    if (verdict == LFW_ALLOW)
        return DECIDE_ACCEPT;
    if (verdict == LFW_REJECT)
        return DECIDE_REJECT;
    return DECIDE_DROP;
}

/* Shared slow-path inspect handler for both rule-level `inspect` and
 * `policy inspect` (SPEC 3.6 + S1 + P3):
 *   1. Live cached verdict in `lfw_verdicts` -> count hit and apply it.
 *   2. Live `LFW_PENDING` tombstone (P3) -> skip duplicate ringbuf upload.
 *   3. Cold miss / expired / stale epoch -> install `LFW_PENDING` tombstone
 *      (BPF_NOEXIST on cold miss to dedup concurrent CPUs), emit once, and
 *      apply provisional `on-miss` verdict. */
static __always_inline enum decision inspect_handle(void *ctx, const int tc, const struct pkt *p, __u32 ifindex,
                                                    __u32 gen, __u32 epoch, __u32 rule_id, int on_miss_allow,
                                                    int check_limit, __u32 limit_id) {
    const enum decision provisional = on_miss_allow ? DECIDE_PROVISIONAL : DECIDE_DROP;
    struct lfw_verdict_key fk = {
        .flow = {.family = p->family, .proto = p->proto, .sport = p->sport, .dport = p->dport},
        .ifindex = ifindex,
        .hook = tc ? LFW_EGRESS : LFW_INGRESS,
    };
    __builtin_memcpy(fk.flow.src, p->src, 16);
    __builtin_memcpy(fk.flow.dst, p->dst, 16);

    const __u64 now = bpf_ktime_get_ns();
    struct lfw_cached_verdict *cv = bpf_map_lookup_elem(&lfw_verdicts, &fk);
    if (cv && cv->generation == epoch && cv->expires_ns > now) {
        if (cv->verdict == LFW_PENDING)
            return provisional; /* P3: inspection already in flight */
        count(LFW_STAT_CACHE_HIT, p->len);
        /* S3: cached reject on VLAN-tagged frame degrades to drop. */
        if (p->vlan_tags && cv->verdict == LFW_REJECT)
            return DECIDE_DROP;
        return accept_if(cv->verdict);
    }

    if (check_limit && !take_token(limit_id, gen))
        return provisional;

    struct lfw_cached_verdict pend = {
        .expires_ns = now + LFW_INSPECT_PENDING_NS,
        .generation = epoch,
        .verdict = LFW_PENDING,
    };
    if (!cv) {
        if (bpf_map_update_elem(&lfw_verdicts, &fk, &pend, BPF_NOEXIST) != 0)
            return provisional; /* another CPU won the upload race */
    } else {
        bpf_map_update_elem(&lfw_verdicts, &fk, &pend, BPF_ANY);
    }
    if (!emit(ctx, tc, ifindex, p, 1, LFW_INSPECT, rule_id, epoch))
        bpf_map_delete_elem(&lfw_verdicts, &fk);
    return provisional;
}

/* noinline: keeps scan/verdict-key scratch separate from lfw_xdp/lfw_tc_egress
 * to stay under the verifier's 512 B combined call-chain stack limit.
 * Callers guarantee `out` is non-NULL and carries `out->gen`. */
__attribute__((noinline)) static enum decision decide(void *ctx, const int tc, const struct pkt *p, __u32 ifindex,
                                                      struct lfw_mark *out) {
    const __u32 gen = out->gen;
    __u32 zero = 0;
    const __u32 *ep = bpf_map_lookup_elem(&lfw_epoch, &zero);
    if (!ep)
        return tc ? DECIDE_ACCEPT : DECIDE_DROP; /* unreachable on ARRAY[0] */
    const __u32 epoch = *ep;

    void *chains = bpf_map_lookup_elem(&lfw_chains, &gen);
    if (!chains)
        return DECIDE_ACCEPT; /* no generation loaded yet */

    struct lfw_chain_key key = {.ifindex = ifindex, .hook = tc ? LFW_EGRESS : LFW_INGRESS};
    struct lfw_chain *chain = bpf_map_lookup_elem(chains, &key);
    if (!chain) {
        key.ifindex = 0;
        chain = bpf_map_lookup_elem(chains, &key);
    }
    if (!chain) {
        key.ifindex = LFW_DEFAULT_IFINDEX;
        chain = bpf_map_lookup_elem(chains, &key);
    }
    if (!chain)
        return tc ? DECIDE_ACCEPT : DECIDE_DROP;

    struct scan s = {
        .p = p,
        .first = chain->first_entry,
        .n = chain->n_entries,
        .gen = gen,
        .verdict = -1,
    };
    if (s.n > LFW_MAX_ENTRIES)
        s.n = LFW_MAX_ENTRIES;
    bpf_loop(s.n, scan_one, &s, 0);

    /* S3: reject on VLAN-tagged frames degrades to drop. */
    if (p->vlan_tags && s.verdict == LFW_REJECT)
        s.verdict = LFW_DROP;

    if (s.verdict >= 0) {
        count(s.rule_id, p->len);
        if (s.flags & LFW_E_LOG)
            emit(ctx, tc, ifindex, p, 0, s.verdict, s.rule_id, epoch);
        out->rej_kind = s.rej_kind;
        out->timeout_s = s.timeout_s;
        return accept_if(s.verdict);
    }

    if (s.candidate) {
        count(s.candidate, p->len);
        return inspect_handle(ctx, tc, p, ifindex, gen, epoch, s.candidate, (s.cand_flags & LFW_E_ONMISS_ALLOW) != 0,
                              0, 0);
    }

    const __u8 policy_verdict =
        p->vlan_tags && chain->policy_verdict == LFW_REJECT ? LFW_DROP : chain->policy_verdict;
    count(chain->policy_id, p->len);
    if (policy_verdict == LFW_INSPECT) {
        return inspect_handle(ctx, tc, p, ifindex, gen, epoch, 0, (chain->policy_flags & LFW_E_ONMISS_ALLOW) != 0,
                              (chain->policy_flags & LFW_E_LIMIT) != 0, chain->policy_limit);
    }
    /* O3: enforce `policy allow|reject with limit N/W` (over-budget fails closed to DROP). */
    if ((chain->policy_flags & LFW_E_LIMIT) && policy_verdict != LFW_DROP &&
        !take_token(chain->policy_limit, gen)) {
        if (chain->policy_flags & LFW_E_LOG)
            emit(ctx, tc, ifindex, p, 0, LFW_DROP, 0, epoch);
        return DECIDE_DROP;
    }
    if (chain->policy_flags & LFW_E_LOG)
        emit(ctx, tc, ifindex, p, 0, policy_verdict, 0, epoch);
    out->rej_kind = chain->policy_reject_kind;
    out->timeout_s = chain->policy_timeout_s;
    return accept_if(policy_verdict);
}

/* --- XDP forwarding + SNAT coordination ------------------------------------ */

/* M7.5 (SPEC 10.5): resolve active generation slot for `ifindex`, checking
 * per-interface canary override `lfw_active_if` before falling back to
 * global `lfw_active[0]`. Returns 1 on success, 0 if `lfw_active[0]` is
 * unreachable. */
static __always_inline int resolve_gen(__u32 ifindex, __u32 *out_gen) {
    const __u32 *ov = bpf_map_lookup_elem(&lfw_active_if, &ifindex);
    if (ov) {
        *out_gen = *ov;
        return 1;
    }
    __u32 zero = 0;
    const __u32 *active = bpf_map_lookup_elem(&lfw_active, &zero);
    if (!active)
        return 0;
    *out_gen = *active;
    return 1;
}

/* M2/O5: true if the egress chain on out_ifindex requires filtering/logging/limiting
 * beyond a pure unconditional ALLOW (+ optional NAT). */
static __always_inline int egress_needs_tc(const struct lfw_chain *ec) {
    return ec && (ec->n_entries > 0 || ec->policy_verdict != LFW_ALLOW ||
                  (ec->policy_flags & (LFW_E_LOG | LFW_E_LIMIT)));
}

/* Forward an accepted, route-marked packet from XDP.
 *
 * Resolves the FIB BEFORE attempting XDP SNAT so that any FIB fallback
 * (XDP_PASS -> Linux stack -> TC egress) never double-NATs the packet.
 * Fail-closed: if SNAT is required and cannot allocate a port or flow entry,
 * the packet is dropped rather than emitted unmapped.
 * noinline: keeps nat_orig and flow keys off lfw_xdp's stack frame. */
__attribute__((noinline)) static int xnat_forward(struct xdp_md *ctx, struct pkt *p, struct lfw_mark *m) {
    const __u64 now = m->now;
    const __u32 gen = m->gen;
    const __u32 timeout_s = m->timeout_s;
    const __u8 d = m->d;
    const __u8 dnat = m->dnat;

    /* O2: de-NAT'd return replies belong to an already-authorized outbound NAT
     * session; never drop them under default-deny egress or re-evaluate under
     * the post-dnat tuple (whose flow lives under the wire tuple). */
    if (dnat) {
        if (d == DECIDE_ACCEPT)
            nat_flow_refresh(m, p, now);
        if (!fib_resolve(ctx, p, m))
            return XDP_PASS;
        return xdp_l2_redirect(ctx, p, m);
    }

    /* M2 + O5 + M7.5: single egress chain lookup using out_ifindex's resolved
     * generation (canary override if active on out_ifindex, else global). */
    __u32 out_gen = gen;
    if (!resolve_gen(m->rm.out_ifindex, &out_gen))
        return XDP_DROP;
    const struct lfw_chain *ec = chain_lookup_gen(out_gen, m->rm.out_ifindex, LFW_EGRESS);
    if (egress_needs_tc(ec)) {
        if (ec->n_entries == 0 && ec->policy_verdict == LFW_DROP &&
            !(ec->policy_flags & (LFW_E_LOG | LFW_E_LIMIT))) {
            count(ec->policy_id, p->len); /* O41: count egress policy drops */
            return XDP_DROP;
        }
        return XDP_PASS; /* TC egress on out_ifindex evaluates rules + SNAT + ct_accept */
    }

    /* Check FIB first: if XDP redirect cannot happen, hand off cleanly to the
     * kernel stack (TC egress on out_ifindex will perform SNAT once if needed). */
    if (!fib_resolve(ctx, p, m)) {
        if (d == DECIDE_ACCEPT && (!ec || ec->nat_kind == LFW_NAT_NONE))
            ct_accept(p, now, gen, timeout_s);
        return XDP_PASS;
    }

    const int nat = nat_snat_xdp(ctx, p, m, ec);
    if (nat < 0)
        return XDP_DROP; /* NAT required but impossible: fail-closed */
    if (nat > 0) {
        if (d != DECIDE_ACCEPT)
            return XDP_DROP; /* never emit a SNAT'd packet without a flow mapping */
        struct lfw_flow *f = ct_accept(p, now, gen, timeout_s);
        if (!f)
            return XDP_DROP; /* lfw_flows saturated: fail-closed */
        f->nat = 1;
        __builtin_memcpy(f->nat_src, m->orig_src, 16);
        f->nat_sport = m->orig_sport;
        nat_record_fwd(p, m);
    } else if (d == DECIDE_ACCEPT) {
        ct_accept(p, now, gen, timeout_s);
    }
    return xdp_l2_redirect(ctx, p, m);
}

/* --- Entry points ---------------------------------------------------------- */

SEC("xdp")
int lfw_xdp(struct xdp_md *ctx) {
    struct pkt p = {};
    if (parse((void *)(long)ctx->data, (void *)(long)ctx->data_end, &p) < 0)
        return XDP_DROP;
    if (!p.family)
        return XDP_PASS; /* non-IP (ARP, etc.) passes */
    const __u64 now = bpf_ktime_get_ns();
    __u32 zero = 0;
    __u32 gen = 0;
    struct lfw_mark *m = bpf_map_lookup_elem(&lfw_mark, &zero);
    if (!m || !resolve_gen(ctx->ingress_ifindex, &gen))
        return XDP_DROP; /* unreachable on ARRAY[0]/PERCPU_ARRAY[0]; fail-closed */
    ct_classify(&p, now, gen);

    __builtin_memset(&m->rm, 0, sizeof(m->rm));
    m->gen = gen;
    m->now = now;
    m->timeout_s = 0;
    m->rej_kind = 0;

    /* De-NAT before routing and chain evaluation (SPEC 10.2). */
    const __u8 dnat = (__u8)nat_dnat((void *)(long)ctx->data, (void *)(long)ctx->data_end, &p, now, m);

    /* Routeset scan (SPEC 3.11) marks egress without stopping evaluation. */
    route_lookup(&p, ctx->ingress_ifindex, gen, &m->rm);

    const enum decision d = decide(ctx, 0, &p, ctx->ingress_ifindex, m);
    if (d == DECIDE_DROP)
        return XDP_DROP;
    if (d == DECIDE_REJECT) {
        /* Never forge a reject from an internal de-NAT'd address on an external link. */
        if (dnat)
            return XDP_DROP;
        return reject_send(ctx, &p, m->rej_kind);
    }
    if (m->rm.out_ifindex) {
        m->d = (__u8)d;
        m->dnat = dnat;
        return xnat_forward(ctx, &p, m);
    }
    if (d == DECIDE_ACCEPT) {
        if (dnat)
            nat_flow_refresh(m, &p, now);
        else
            ct_accept(&p, now, m->gen, m->timeout_s);
    }
    return XDP_PASS;
}

SEC("tc")
int lfw_tc_egress(struct __sk_buff *skb) {
    /* P4 + O16: linearize only when non-linear, fail-closed if pull fails. */
    const __u32 lin = (__u32)((void *)(long)skb->data_end - (void *)(long)skb->data);
    const __u32 want = skb->len < LFW_SLICE_MAX ? skb->len : LFW_SLICE_MAX;
    if (lin < want && bpf_skb_pull_data(skb, want) < 0)
        return TC_ACT_SHOT;
    struct pkt p = {};
    if (parse((void *)(long)skb->data, (void *)(long)skb->data_end, &p) < 0 || !p.family)
        return TC_ACT_OK;
    const __u64 now = bpf_ktime_get_ns();
    __u32 zero = 0;
    __u32 gen = 0;
    struct lfw_mark *m = bpf_map_lookup_elem(&lfw_mark, &zero);
    if (!m || !resolve_gen(skb->ifindex, &gen))
        return TC_ACT_OK; /* unreachable on ARRAY[0]/PERCPU_ARRAY[0] */
    ct_classify(&p, now, gen);
    m->gen = gen;
    m->now = now;
    m->timeout_s = 0;
    m->rej_kind = 0;
    const enum decision d = decide(skb, 1, &p, skb->ifindex, m);
    if (d == DECIDE_ACCEPT) {
        const int nat = nat_snat_tc(skb, &p, skb->ifindex, m);
        if (nat < 0)
            return TC_ACT_SHOT;
        if (nat > 0) {
            struct lfw_flow *f = ct_accept(&p, now, m->gen, m->timeout_s);
            if (!f)
                return TC_ACT_SHOT; /* lfw_flows full: never emit unmapped SNAT packet */
            f->nat = 1;
            __builtin_memcpy(f->nat_src, m->orig_src, 16);
            f->nat_sport = m->orig_sport;
            nat_record_fwd(&p, m);
        } else {
            ct_accept(&p, now, m->gen, m->timeout_s);
        }
    }
    return d == DECIDE_DROP || d == DECIDE_REJECT ? TC_ACT_SHOT : TC_ACT_OK;
}
