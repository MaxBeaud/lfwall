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

static __always_inline void route_lookup(const struct pkt *p, __u32 in_ifindex, __u32 gen,
                                         struct route_mark *mark) {
    struct route_scan s = {.p = p, .in_ifindex = in_ifindex, .gen = gen, .mark = mark};
    bpf_loop(LFW_MAX_ROUTES, route_one, &s, 0);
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

/* Apply L2 rewrite from `m->smac`/`m->dmac` and redirect to `m->rm.out_ifindex`. */
static __always_inline int xdp_l2_redirect(struct xdp_md *ctx, const struct pkt *p, const struct lfw_mark *m) {
    void *data = (void *)(long)ctx->data;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > (void *)(long)ctx->data_end)
        return XDP_PASS;
    __builtin_memcpy(eth->h_dest, m->dmac, ETH_ALEN);
    __builtin_memcpy(eth->h_source, m->smac, ETH_ALEN);
    const int redir = bpf_redirect(m->rm.out_ifindex, 0);
    if (redir == XDP_REDIRECT)
        count(LFW_STAT_REDIRECT_BASE + m->rm.route_id, p->len);
    return redir;
}

#endif /* LFWALL_XDP_BPF_ROUTE_H */
