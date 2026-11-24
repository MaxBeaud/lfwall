// SPDX-License-Identifier: GPL-2.0
/*
 * IPv4 SNAT / masquerade and ingress de-NAT (SPEC 10.2).
 *
 * Security invariant (audit PART 6 item 12): `lfw_flows` is the sole
 * authoritative store for NAT mappings. De-NAT on ingress reads ONLY
 * `lfw_flows` under the wire tuple — an expired or removed flow can never be
 * resurrected to deliver traffic to an internal host.
 */
#ifndef LFWALL_XDP_BPF_NAT_H
#define LFWALL_XDP_BPF_NAT_H

#include "xdp/bpf_ct.h"
#include "xdp/bpf_maps.h"
#include "xdp/bpf_parse.h"

/* Lookup chain for (ifindex, hook), falling back to wildcard (0) then
 * `default` sentinel (LFW_DEFAULT_IFINDEX, which never carries NAT). */
static __always_inline struct lfw_chain *chain_lookup(__u32 ifindex, __u32 hook) {
    const __u32 zero = 0;
    __u32 *active = bpf_map_lookup_elem(&lfw_active, &zero);
    const __u32 gen = active ? *active : 0;
    void *chains = bpf_map_lookup_elem(&lfw_chains, &gen);
    if (!chains)
        return NULL;
    struct lfw_chain_key key = {.ifindex = ifindex, .hook = hook};
    struct lfw_chain *c = bpf_map_lookup_elem(chains, &key);
    if (!c) {
        key.ifindex = 0;
        c = bpf_map_lookup_elem(chains, &key);
    }
    if (!c) {
        key.ifindex = LFW_DEFAULT_IFINDEX;
        c = bpf_map_lookup_elem(chains, &key);
    }
    return c;
}

#define LFW_NAT_PORT_MIN 1024
#define LFW_NAT_PORT_TRIES 8

/* Pick the translated source port (or ICMP echo id) for SNAT.
 *
 * 1. O(1) fast path: check `lfw_nat_fwd` hint and verify liveness + matching
 *    `nat_ip` in `lfw_flows` (handles port collisions and masquerade IP changes).
 * 2. Bounded linear probe over `lfw_flows` (expiry-aware via `ct_find()`).
 * Returns 0 if no port is available (fail-closed: never share a mapping).
 *
 * noinline: shared across ICMP/TCP/UDP in both XDP and TC SNAT paths,
 * cutting ~8k duplicated instructions and keeping the flow-key scratch off
 * the caller's stack frame. */
__attribute__((noinline)) static __u16 nat_pick_port(const struct pkt *p, const __u8 *nat_ip, __u64 now) {
    const int is_icmp_req = (p->proto == IPPROTO_ICMP && p->icmp_type == 8);
    const __u32 src4 = *(__u32 *)p->src;
    const __u32 dst4 = *(__u32 *)p->dst;
    const __u32 nat4 = *(__u32 *)nat_ip;
    struct lfw_flow_key k = {};
    k.family = 4;
    k.proto = p->proto;
    k.sport = p->sport;
    k.dport = p->dport;
    *(__u32 *)k.src = src4;
    *(__u32 *)k.dst = dst4;
    const struct lfw_nat_fwd_val *nh = bpf_map_lookup_elem(&lfw_nat_fwd, &k);
    if (nh && *(__u32 *)nh->nat_ip == nat4) {
        const __u16 hport = nh->nat_sport;
        const __u16 wdport = is_icmp_req ? hport : p->dport;
        canon4(p->proto, nat4, hport, dst4, wdport, &k);
        const struct lfw_flow *wf = ct_find(&k, now);
        if (wf && wf->nat && wf->nat_sport == p->sport && *(__u32 *)wf->nat_src == src4)
            return hport;
    }

    __u16 port = p->sport < LFW_NAT_PORT_MIN ? (__u16)LFW_NAT_PORT_MIN : p->sport;
    #pragma clang loop unroll(disable)
    for (int i = 0; i < LFW_NAT_PORT_TRIES; i++) {
        const __u16 wdport = is_icmp_req ? port : p->dport;
        canon4(p->proto, nat4, port, dst4, wdport, &k);
        const struct lfw_flow *f = ct_find(&k, now);
        if (!f)
            return port;
        if (f->nat && f->nat_sport == p->sport && *(__u32 *)f->nat_src == src4)
            return port;
        port = port < 65535 ? port + 1 : (__u16)LFW_NAT_PORT_MIN;
    }
    return 0;
}

/* Original (pre-SNAT) source fields saved for recording in `lfw_flows` and `lfw_nat_fwd`. */
struct nat_orig {
    __u8 src[16];
    __u16 sport;
    __u16 dport; /* saved for ICMP echo whose p->dport is overwritten with the new id */
};

/* Record the outbound original -> wire hint in `lfw_nat_fwd`.
 * noinline: keeps key/value scratch off xnat_forward/lfw_tc_egress stack. */
__attribute__((noinline)) static void nat_record_fwd(const struct pkt *wire_p, const struct nat_orig *orig) {
    struct lfw_flow_key ok = {
        .family = wire_p->family,
        .proto = wire_p->proto,
        .sport = orig->sport,
        .dport = orig->dport,
    };
    __builtin_memcpy(ok.src, orig->src, 16);
    __builtin_memcpy(ok.dst, wire_p->dst, 16);
    struct lfw_nat_fwd_val nv = {.nat_sport = wire_p->sport};
    __builtin_memcpy(nv.nat_ip, wire_p->src, 16);
    bpf_map_update_elem(&lfw_nat_fwd, &ok, &nv, BPF_ANY);
}

/* Direct-write SNAT rewrite for XDP redirect path.
 * Returns 1 on rewrite, -1 on failure (fail-closed -> drop). */
static __always_inline int nat_rewrite_xdp(struct xdp_md *ctx, struct pkt *p, const struct lfw_chain *chain,
                                           __u64 now) {
    __u8 *data = (__u8 *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    __u8 *ip = data + 14 + ((__u32)p->vlan_tags & 3) * 4;
    if ((void *)(ip + sizeof(struct iphdr)) > end)
        return -1;
    const __u32 ihl = ((*(volatile __u8 *)ip) & 0x0F) * 4;
    if (ihl < sizeof(struct iphdr))
        return -1;
    __u8 *l4 = ip + ihl;

    const __u32 old_saddr = *(volatile __u32 *)(ip + 12);
    const __u32 new_saddr = *(__u32 *)&chain->nat_ip[0];
    __u16 old_port16 = 0, new_port16 = 0;
    __u16 *check = NULL;
    int is_icmp = 0;
    int is_udp = 0;

    if (p->proto == IPPROTO_ICMP && p->icmp_type == 8) {
        /* ICMPv4 echo request: identifier acts as port; checksum has NO pseudo-header. */
        if ((void *)(l4 + 8) > end)
            return -1;
        old_port16 = *(__u16 *)(l4 + 4);
        new_port16 = bpf_htons(nat_pick_port(p, chain->nat_ip, now));
        if (!new_port16)
            return -1;
        check = (__u16 *)(l4 + 2);
        is_icmp = 1;
        *(__u16 *)(l4 + 4) = new_port16;
        p->sport = p->dport = bpf_ntohs(new_port16);
    } else if (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP) {
        /* Bound L4 checksum field explicitly: UDP 6..7, TCP 16..17. */
        is_udp = (p->proto == IPPROTO_UDP);
        if ((void *)(l4 + (is_udp ? 8U : 18U)) > end)
            return -1;
        old_port16 = *(__u16 *)l4;
        new_port16 = bpf_htons(nat_pick_port(p, chain->nat_ip, now));
        if (!new_port16)
            return -1;
        check = (__u16 *)(l4 + (is_udp ? 6 : 16));
        *(__u16 *)l4 = new_port16;
        p->sport = bpf_ntohs(new_port16);
    } else {
        return -1; /* untranslatable L4 protocol: fail-closed */
    }

    *(volatile __u32 *)(ip + 12) = new_saddr;
    struct iphdr *iph = (void *)ip;
    iph->check = csum_replace4(iph->check, old_saddr, new_saddr);

    if (is_icmp) {
        *check = csum_replace2(*check, old_port16, new_port16);
    } else if (is_udp) {
        /* RFC 768: IPv4 UDP checksum 0 means "no checksum" -> leave untouched. */
        if (*check != 0) {
            __u16 c = csum_replace4(*check, old_saddr, new_saddr);
            c = csum_replace2(c, old_port16, new_port16);
            *check = csum_udp_nonzero(c);
        }
    } else {
        __u16 c = csum_replace4(*check, old_saddr, new_saddr);
        *check = csum_replace2(c, old_port16, new_port16);
    }

    __builtin_memcpy(p->src, chain->nat_ip, 4);
    return 1;
}

/* Helper-based SNAT rewrite for TC egress skb path.
 * Uses bpf_l3_csum_replace + bpf_l4_csum_replace with explicit field byte sizes
 * (sizeof(__u32) / sizeof(__u16)) and BPF_F_MARK_MANGLED_0 for UDP.
 * Returns 1 on rewrite, -1 on failure (fail-closed -> TC_ACT_SHOT). */
static __always_inline int nat_rewrite_tc(struct __sk_buff *skb, struct pkt *p, const struct lfw_chain *chain,
                                          __u64 now) {
    void *end = (void *)(long)skb->data_end;
    __u8 *data = (__u8 *)(long)skb->data;
    const __u32 mac = 14 + ((__u32)p->vlan_tags & 3) * 4;
    const __u8 *ip = data + mac;
    if ((void *)(ip + sizeof(struct iphdr)) > end)
        return -1;
    const __u32 ihl = ((*(volatile __u8 *)ip) & 0x0F) * 4;
    if (ihl < sizeof(struct iphdr))
        return -1;
    const __u32 l4 = mac + ihl;

    const __u32 old_saddr = *(volatile __u32 *)(ip + 12);
    const __u32 new_saddr = *(__u32 *)&chain->nat_ip[0];
    __u16 old_port16 = 0, new_port16 = 0;
    __u32 check_off = 0, port_off = 0;
    int is_icmp = 0;
    int is_udp = 0;
    int udp_has_csum = 0;

    if (p->proto == IPPROTO_ICMP && p->icmp_type == 8) {
        if ((void *)(ip + ihl + 8) > end)
            return -1;
        old_port16 = *(__u16 *)(ip + ihl + 4);
        new_port16 = bpf_htons(nat_pick_port(p, chain->nat_ip, now));
        if (!new_port16)
            return -1;
        check_off = l4 + 2;
        port_off = l4 + 4;
        is_icmp = 1;
        p->sport = p->dport = bpf_ntohs(new_port16);
    } else if (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP) {
        is_udp = (p->proto == IPPROTO_UDP);
        if ((void *)(ip + ihl + (is_udp ? 8U : 18U)) > end)
            return -1;
        old_port16 = *(__u16 *)(ip + ihl);
        new_port16 = bpf_htons(nat_pick_port(p, chain->nat_ip, now));
        if (!new_port16)
            return -1;
        check_off = l4 + (is_udp ? 6 : 16);
        port_off = l4;
        if (is_udp)
            udp_has_csum = (*(__u16 *)(ip + ihl + 6) != 0);
        p->sport = bpf_ntohs(new_port16);
    } else {
        return -1;
    }

    /* Update IPv4 source address and IPv4 header checksum. */
    if (bpf_skb_store_bytes(skb, mac + 12, &new_saddr, sizeof(new_saddr), 0))
        return -1;
    if (bpf_l3_csum_replace(skb, mac + 10, old_saddr, new_saddr, sizeof(__u32)))
        return -1;

    /* Update L4 checksum before storing the new port/id. */
    if (is_icmp) {
        if (bpf_l4_csum_replace(skb, check_off, old_port16, new_port16, sizeof(__u16)))
            return -1;
    } else if (!is_udp || udp_has_csum) {
        const __u64 uflag = is_udp ? BPF_F_MARK_MANGLED_0 : 0;
        if (bpf_l4_csum_replace(skb, check_off, old_saddr, new_saddr, BPF_F_PSEUDO_HDR | uflag | sizeof(__u32)))
            return -1;
        if (bpf_l4_csum_replace(skb, check_off, old_port16, new_port16, uflag | sizeof(__u16)))
            return -1;
    }
    if (bpf_skb_store_bytes(skb, port_off, &new_port16, sizeof(new_port16), 0))
        return -1;

    __builtin_memcpy(p->src, chain->nat_ip, 4);
    return 1;
}

/* SNAT entry point for TC egress.
 * Returns: 1 = translated, 0 = no NAT needed, -1 = fail-closed drop. */
__attribute__((noinline)) static int nat_snat_tc(struct __sk_buff *skb, struct pkt *p, __u32 ifindex, __u64 now,
                                                 struct nat_orig *out) {
    out->sport = p->sport;
    out->dport = p->dport;
    __builtin_memcpy(out->src, p->src, 16);

    const struct lfw_chain *chain = chain_lookup(ifindex, LFW_EGRESS);
    if (!chain || chain->nat_kind == LFW_NAT_NONE)
        return 0;
    if (p->family != 4)
        return -1; /* SPEC 10.2: IPv4 NAT only */
    if (p->has_inner || p->ip_frag)
        return -1;
    /* Router-local traffic already originating from the NAT IP needs no SNAT. */
    if (*(__u32 *)&p->src[0] == *(__u32 *)&chain->nat_ip[0])
        return 0;
    return nat_rewrite_tc(skb, p, chain, now);
}

/* SNAT entry point for XDP redirect path (bypasses TC qdisc).
 * Returns: 1 = translated, 0 = no NAT needed, -1 = fail-closed drop. */
__attribute__((noinline)) static int nat_snat_xdp(struct xdp_md *ctx, struct pkt *p, __u32 ifindex, __u64 now,
                                                  struct nat_orig *out) {
    out->sport = p->sport;
    out->dport = p->dport;
    __builtin_memcpy(out->src, p->src, 16);

    const struct lfw_chain *chain = chain_lookup(ifindex, LFW_EGRESS);
    if (!chain || chain->nat_kind == LFW_NAT_NONE)
        return 0;
    if (p->family != 4)
        return -1;
    if (p->has_inner || p->ip_frag)
        return -1;
    if (*(__u32 *)&p->src[0] == *(__u32 *)&chain->nat_ip[0])
        return 0;
    return nat_rewrite_xdp(ctx, p, chain, now);
}

/* Ingress de-NAT (SPEC 10.2): runs BEFORE route_lookup() and decide().
 *
 * Looks up ONLY `lfw_flows` under the wire tuple via `ct_find()` — an expired
 * or deleted flow is never resurrected (audit PART 6 item 12). On hit, rewrites
 * packet dst IP + dst port/ICMP id back to the internal host and updates `p`
 * while preserving the wire dst in `m` for `nat_flow_refresh()`.
 *
 * Returns 1 if de-NAT'd, 0 otherwise. */
__attribute__((noinline)) static int nat_dnat(void *data, void *end, struct pkt *p, __u64 now, struct lfw_mark *m) {
    if (p->family != 4 || p->has_inner || p->ip_frag)
        return 0;
    __builtin_memcpy(m->wire_dst, p->dst, 16);
    m->wire_dport = p->dport;

    struct lfw_flow_key k = {};
    canon(p->family, p->proto, p->src, p->sport, p->dst, p->dport, &k);
    const struct lfw_flow *f = ct_find(&k, now);
    if (!f || !f->nat)
        return 0;

    /* Verify this packet is actually a reply aimed at the NAT endpoint. */
    const __u8 *nat_addr = f->orig_is_a ? k.src : k.dst;
    const __u16 nat_port = f->orig_is_a ? k.sport : k.dport;
    if (p->dport != nat_port || !addr16_eq(p->dst, nat_addr))
        return 0;

    __u8 *ip = (__u8 *)data + 14 + ((__u32)p->vlan_tags & 3) * 4;
    if ((void *)(ip + sizeof(struct iphdr)) > end)
        return 0;
    const __u32 ihl = ((*(volatile __u8 *)ip) & 0x0F) * 4;
    if (ihl < sizeof(struct iphdr))
        return 0;
    __u8 *l4 = ip + ihl;

    const __u32 old_daddr = *(volatile __u32 *)(ip + 16);
    const __u32 new_daddr = *(__u32 *)&f->nat_src[0];
    const __u16 old_port16 = bpf_htons(m->wire_dport);
    const __u16 new_port16 = bpf_htons(f->nat_sport);
    __u16 *check = NULL;
    int is_icmp = 0;
    int is_udp = 0;

    if (p->proto == IPPROTO_ICMP && p->icmp_type == 0) {
        /* ICMPv4 echo reply: id at l4+4, checksum at l4+2 (NO pseudo-header). */
        if ((void *)(l4 + 8) > end)
            return 0;
        check = (__u16 *)(l4 + 2);
        is_icmp = 1;
        *(__u16 *)(l4 + 4) = new_port16;
        p->sport = p->dport = f->nat_sport;
    } else if (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP) {
        /* Bound L4 checksum field explicitly: UDP 6..7, TCP 16..17. */
        is_udp = (p->proto == IPPROTO_UDP);
        if ((void *)(l4 + (is_udp ? 8U : 18U)) > end)
            return 0;
        check = (__u16 *)(l4 + (is_udp ? 6 : 16));
        *(__u16 *)(l4 + 2) = new_port16;
        p->dport = f->nat_sport;
    } else {
        return 0;
    }

    *(volatile __u32 *)(ip + 16) = new_daddr;
    struct iphdr *iph = (void *)ip;
    iph->check = csum_replace4(iph->check, old_daddr, new_daddr);

    if (is_icmp) {
        *check = csum_replace2(*check, old_port16, new_port16);
    } else if (is_udp) {
        if (*check != 0) {
            __u16 c = csum_replace4(*check, old_daddr, new_daddr);
            c = csum_replace2(c, old_port16, new_port16);
            *check = csum_udp_nonzero(c);
        }
    } else {
        __u16 c = csum_replace4(*check, old_daddr, new_daddr);
        *check = csum_replace2(c, old_port16, new_port16);
    }

    __builtin_memcpy(p->dst, f->nat_src, 4);
    return 1;
}

/* Refresh an existing NAT flow under its wire key when a de-NAT'd reply is
 * accepted. Never inserts a new flow if the mapping vanished. */
__attribute__((noinline)) static void nat_flow_refresh(const struct lfw_mark *m, const struct pkt *p, __u64 now) {
    struct lfw_flow_key k = {};
    const __u16 wire_sport = (p->proto == IPPROTO_ICMP && p->icmp_type == 0) ? m->wire_dport : p->sport;
    canon(p->family, p->proto, p->src, wire_sport, m->wire_dst, m->wire_dport, &k);
    struct lfw_flow *f = bpf_map_lookup_elem(&lfw_flows, &k);
    if (!f || !f->nat)
        return; /* mapping gone: never resurrect */
    f->last_ns = now;
    f->replied = 1;
    if (p->proto == IPPROTO_TCP && (p->tcp_flags & (TCPF_FIN | TCPF_RST)))
        f->closing = 1;
}

#endif /* LFWALL_XDP_BPF_NAT_H */
