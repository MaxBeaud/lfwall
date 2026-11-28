// SPDX-License-Identifier: GPL-2.0
/*
 * Routeset evaluation (SPEC 3.11) and FIB-backed XDP redirection.
 */
#ifndef LFWALL_XDP_BPF_ROUTE_H
#define LFWALL_XDP_BPF_ROUTE_H

#include "xdp/bpf_maps.h"
#include "xdp/bpf_parse.h"

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

/* Forward declarations provided by lfwall.bpf.c. */
static __always_inline int entry_matches(const struct lfw_entry *e, const struct pkt *p, __u32 gen);
static __always_inline void count(__u32 id, __u32 len);

struct route_scan {
    const struct pkt *p;
    __u32 in_ifindex;
    __u32 gen;
    struct route_mark *mark;
};

static long route_one(__u32 i, void *arg) {
    struct route_scan *s = arg;
    const __u32 gen = s->gen;
    void *routes = bpf_map_lookup_elem(&lfw_routes, &gen);
    if (!routes)
        return 1;
    /* Inner array is sized to exact route count: first missing slot ends scan. */
    const struct lfw_route *r = bpf_map_lookup_elem(routes, &i);
    if (!r)
        return 1;
    if (!r->out_ifindex)
        return 0;
    if (r->in_ifindex && r->in_ifindex != s->in_ifindex)
        return 0;
    if (!entry_matches(&r->match, s->p, gen))
        return 0;
    s->mark->out_ifindex = r->out_ifindex;
    s->mark->route_id = r->match.rule_id;
    s->mark->gw_family = r->gw_family;
    __builtin_memcpy(s->mark->gw, r->gw, sizeof(s->mark->gw));
    __builtin_memcpy(s->mark->gw_mac, r->gw_mac, sizeof(s->mark->gw_mac));
    return 1;
}

/* P1: O(1) LPM fast path + epoch-tagged LRU route cache + exact-count fallback.
 *
 *   1. count == 0: host firewall mode -> instant return (zero map/loop work).
 *   2. lpm_only == 1: pure destination-CIDR routeset -> single O(1) LPM trie
 *      lookup (`lfw_route_lpm[gen]`), compiled so longest-prefix matches DSL
 *      first-match semantics identically (shadowed narrower prefixes omitted).
 *   3. cacheable == 1: policy routes (from/proto/ports/vlan/in_ifindex) ->
 *      O(1) `lfw_route_cache` LRU lookup tagged with monotonic `lfw_epoch`;
 *      on miss, scans exact `meta->count` routes and populates the cache
 *      (including negative hits).
 *   4. Otherwise (state/len/conns/tcp-flags/icmp/fragment/dynamic sets) ->
 *      scans exact `meta->count` routes without caching.
 *
 * noinline: keeps LPM/cache keys off lfw_xdp's stack frame. */
__attribute__((noinline)) static void route_lookup(const struct pkt *p, __u32 in_ifindex, __u32 gen,
                                                   struct route_mark *mark) {
    const struct lfw_route_meta *meta = bpf_map_lookup_elem(&lfw_route_meta, &gen);
    if (!meta || !meta->count)
        return;

    if (meta->lpm_only) {
        void *lpm = bpf_map_lookup_elem(&lfw_route_lpm, &gen);
        void *routes = bpf_map_lookup_elem(&lfw_routes, &gen);
        if (!lpm || !routes)
            return;
        struct lfw_route_lpm_key lk = {};
        lk.prefixlen = LFW_ROUTE_LPM_FIXED_BITS + (p->family == 4 ? 32 : 128);
        lk.family = p->family;
        __builtin_memcpy(lk.addr, p->dst, 16);
        const __u32 *idx = bpf_map_lookup_elem(lpm, &lk);
        if (!idx)
            return;
        __u32 ridx = *idx;
        const struct lfw_route *r = bpf_map_lookup_elem(routes, &ridx);
        if (!r || !r->out_ifindex)
            return;
        mark->out_ifindex = r->out_ifindex;
        mark->route_id = r->match.rule_id;
        mark->gw_family = r->gw_family;
        __builtin_memcpy(mark->gw, r->gw, sizeof(mark->gw));
        __builtin_memcpy(mark->gw_mac, r->gw_mac, sizeof(mark->gw_mac));
        return;
    }

    __u32 n = meta->count;
    if (n > LFW_MAX_ROUTES)
        n = LFW_MAX_ROUTES;

    if (meta->cacheable) {
        const __u32 zero = 0;
        const __u32 *ep = bpf_map_lookup_elem(&lfw_epoch, &zero);
        if (!ep)
            return;
        const __u32 epoch = *ep;
        struct lfw_route_cache_key ck = {
            .in_ifindex = in_ifindex,
            .family = p->family,
            .proto = p->proto,
            .sport = p->sport,
            .dport = p->dport,
            .vlan0 = p->vlan_ids[0],
            .vlan1 = p->vlan_ids[1],
        };
        __builtin_memcpy(ck.src, p->src, 16);
        __builtin_memcpy(ck.dst, p->dst, 16);
        const struct lfw_route_cache_val *cv = bpf_map_lookup_elem(&lfw_route_cache, &ck);
        if (cv && cv->epoch == epoch) {
            mark->out_ifindex = cv->out_ifindex;
            mark->route_id = cv->route_id;
            mark->gw_family = cv->gw_family;
            __builtin_memcpy(mark->gw, cv->gw, sizeof(mark->gw));
            __builtin_memcpy(mark->gw_mac, cv->gw_mac, sizeof(mark->gw_mac));
            return;
        }
        struct route_scan s = {.p = p, .in_ifindex = in_ifindex, .gen = gen, .mark = mark};
        bpf_loop(n, route_one, &s, 0);
        struct lfw_route_cache_val nv = {
            .epoch = epoch,
            .out_ifindex = mark->out_ifindex,
            .route_id = mark->route_id,
            .gw_family = mark->gw_family,
        };
        __builtin_memcpy(nv.gw, mark->gw, sizeof(nv.gw));
        __builtin_memcpy(nv.gw_mac, mark->gw_mac, sizeof(nv.gw_mac));
        bpf_map_update_elem(&lfw_route_cache, &ck, &nv, BPF_ANY);
        return;
    }

    struct route_scan s = {.p = p, .in_ifindex = in_ifindex, .gen = gen, .mark = mark};
    bpf_loop(n, route_one, &s, 0);
}

/* Resolve next-hop L2 addresses via kernel FIB without modifying the packet.
 * Stores smac/dmac into the per-CPU scratch cell `m`.
 * Returns 1 if ready for XDP redirect, 0 to fall back to kernel routing (XDP_PASS).
 *
 * Resolving FIB BEFORE SNAT prevents double-NAT if FIB falls back to XDP_PASS
 * (which then traverses the Linux routing stack and TC egress).
 * noinline: keeps struct bpf_fib_lookup off lfw_xdp's stack frame. */
__attribute__((noinline)) static int fib_resolve(struct xdp_md *ctx, const struct pkt *p, struct lfw_mark *m) {
    if (p->vlan_tags)
        return 0; /* multi-tag L2 rewrite is out of scope for 1.0 */
    struct bpf_fib_lookup pfmt = {};
    /* bpf_fib_lookup expects Linux AF_INET (2) / AF_INET6 (10), not IP version 4/6. */
    pfmt.family = p->family == 4 ? AF_INET : AF_INET6;
    pfmt.l4_protocol = p->proto;
    pfmt.tot_len = p->len > 0xFFFF ? 0xFFFF : (__u16)p->len;
    pfmt.ifindex = ctx->ingress_ifindex;
    if (p->family == 4) {
        __builtin_memcpy(&pfmt.ipv4_src, p->src, 4);
        __builtin_memcpy(&pfmt.ipv4_dst, m->rm.gw_family == 4 ? m->rm.gw : p->dst, 4);
    } else {
        __builtin_memcpy(pfmt.ipv6_src, p->src, 16);
        __builtin_memcpy(pfmt.ipv6_dst, m->rm.gw_family == 6 ? m->rm.gw : p->dst, 16);
    }
    const int rc = bpf_fib_lookup(ctx, &pfmt, sizeof(pfmt), BPF_FIB_LOOKUP_DIRECT);
    if (rc != BPF_FIB_LKUP_RET_SUCCESS || pfmt.ifindex != (int)m->rm.out_ifindex)
        return 0;
    __builtin_memcpy(m->smac, pfmt.smac, ETH_ALEN);
    __builtin_memcpy(m->dmac, pfmt.dmac, ETH_ALEN);
    return 1;
}

/* Apply L3 TTL/hop-limit decrement (M4) + L2 MAC rewrite from `m->smac`/`m->dmac`
 * and redirect to `m->rm.out_ifindex`. Packets with TTL/hop_limit <= 1 fall back
 * to XDP_PASS so the Linux stack emits ICMP(v6) Time Exceeded (traceroute / loop
 * prevention). */
static __always_inline int xdp_l2_redirect(struct xdp_md *ctx, const struct pkt *p, const struct lfw_mark *m) {
    /* O50: explicit VLAN guard (fib_resolve already skips VLAN-tagged frames). */
    if (p->vlan_tags)
        return XDP_PASS;
    __u8 *data = (__u8 *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = (void *)data;
    if ((void *)(eth + 1) > end)
        return XDP_PASS;
    if (p->family == 4) {
        struct iphdr *iph = (void *)(eth + 1);
        if ((void *)(iph + 1) > end)
            return XDP_PASS;
        if (iph->ttl <= 1)
            return XDP_PASS;
        const __u16 old_tp = *(__u16 *)((__u8 *)iph + 8);
        iph->ttl--;
        const __u16 new_tp = *(__u16 *)((__u8 *)iph + 8);
        iph->check = csum_replace2(iph->check, old_tp, new_tp);
    } else if (p->family == 6) {
        struct ipv6hdr *ip6 = (void *)(eth + 1);
        if ((void *)(ip6 + 1) > end)
            return XDP_PASS;
        if (ip6->hop_limit <= 1)
            return XDP_PASS;
        ip6->hop_limit--;
    }
    __builtin_memcpy(eth->h_dest, m->dmac, ETH_ALEN);
    __builtin_memcpy(eth->h_source, m->smac, ETH_ALEN);
    const int redir = bpf_redirect(m->rm.out_ifindex, 0);
    if (redir == XDP_REDIRECT)
        count(LFW_STAT_REDIRECT_BASE + m->rm.route_id, p->len);
    return redir;
}

#endif /* LFWALL_XDP_BPF_ROUTE_H */
