// SPDX-License-Identifier: GPL-2.0
/*
 * Packet representation, checksum helpers, and fail-closed L2/L3/L4 parser.
 */
#ifndef LFWALL_XDP_BPF_PARSE_H
#define LFWALL_XDP_BPF_PARSE_H

#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>

#include "xdp/abi.h"

struct pkt {
    __u8 family;       /* 4, 6, or 0 (non-IP) */
    __u8 proto;
    __u8 tcp_flags;
    __u8 state;        /* lfw_ct_state, populated by ct_classify() */
    __u8 vlan_tags;    /* number of 802.1Q/802.1ad tags traversed */
    __u16 vlan_ids[2]; /* outer/inner VID; 0 = absent */
    __u8 ip_frag;      /* non-initial fragment (`fragment` matcher) */
    __u8 icmp_type;
    __u8 icmp_code;
    __u16 sport;       /* ICMP echo: identifier in both sport and dport */
    __u16 dport;
    __u32 len;         /* L3 length clamped to actual frame bytes (S13) */
    __u8 src[16];
    __u8 dst[16];
    /* Quoted inner header for ICMP errors (`state related`). */
    __u8 has_inner;
    __u8 inner_proto;
    __u16 inner_sport;
    __u16 inner_dport;
    __u8 inner_src[16];
    __u8 inner_dst[16];
};

#define TCPF_FIN 0x01
#define TCPF_SYN 0x02
#define TCPF_RST 0x04
#define TCPF_ACK 0x10

#define LFW_MAX_VLAN_TAGS 2 /* 802.1Q and QinQ 802.1ad */
#define LFW_MAX_IPV6_EXT 6  /* IPv6 extension headers walked before L4 */

static __always_inline int is_icmp_echo(__u8 proto, __u8 type) {
    return (proto == IPPROTO_ICMP && (type == 8 || type == 0)) ||
           (proto == IPPROTO_ICMPV6 && (type == 128 || type == 129));
}

static __always_inline int is_icmp_error(__u8 proto, __u8 type) {
    return (proto == IPPROTO_ICMP && (type == 3 || type == 4 || type == 5 || type == 11 || type == 12)) ||
           (proto == IPPROTO_ICMPV6 && type >= 1 && type <= 4);
}

static __always_inline int addr16_eq(const __u8 *a, const __u8 *b) {
#pragma unroll
    for (int i = 0; i < 16; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

/* --- Checksum helpers ------------------------------------------------------ */

/* Accumulate 16-bit big-endian words into a 32-bit running sum.
 * Must return __u32 so carry bits are preserved for csum_fold(). */
static __always_inline __u32 csum_add(__u32 c, const void *data, __u32 len) {
    const __u8 *b = data;
    while (len > 1) {
        c += ((__u32)b[0] << 8) | b[1];
        b += 2;
        len -= 2;
    }
    if (len)
        c += (__u32)b[0] << 8;
    return c;
}

static __always_inline __u16 csum_fold(__u32 c) {
    c = (c & 0xFFFF) + (c >> 16);
    c = (c & 0xFFFF) + (c >> 16);
    return (__u16)~c;
}

/* RFC 1624 Eq. 3 incremental checksum update (byte-order invariant on stored 16-bit words). */
static __always_inline __u16 csum_replace2(__u16 check, __u16 old_val, __u16 new_val) {
    const __u32 c = (__u32)(~check & 0xFFFF) + (__u32)(~old_val & 0xFFFF) + (__u32)new_val;
    return csum_fold(c);
}

static __always_inline __u16 csum_replace4(__u16 check, __u32 old_val, __u32 new_val) {
    const __u32 c = (__u32)(~check & 0xFFFF) + (__u32)(~(old_val & 0xFFFF) & 0xFFFF) +
                    (__u32)(~(old_val >> 16) & 0xFFFF) + (new_val & 0xFFFF) + (new_val >> 16);
    return csum_fold(c);
}

/* RFC 768: a computed IPv4 UDP checksum of 0x0000 must be transmitted as 0xFFFF. */
static __always_inline __u16 csum_udp_nonzero(__u16 res) {
    return res ? res : 0xFFFF;
}

/* --- Parser ---------------------------------------------------------------- */

/* S13: bound `len` to the actual L3 bytes present in the frame so attacker-
 * controlled tot_len/payload_len cannot spoof `len` rules or wrap in 16 bits. */
static __always_inline __u32 clamp_len(__u32 declared, const __u8 *l3, const __u8 *end) {
    const __u32 real = (__u32)(end - l3);
    return declared < real ? declared : real;
}

/* Parse the inner IP + 8-byte L4 header quoted inside an ICMP error (no IPv6 EH walk). */
static __always_inline void parse_inner(void *in, void *end, struct pkt *p) {
    void *l4;
    if (p->family == 4) {
        struct iphdr *ip = in;
        if ((void *)(ip + 1) > end || ip->ihl < 5)
            return;
        p->inner_proto = ip->protocol;
        __builtin_memcpy(p->inner_src, &ip->saddr, 4);
        __builtin_memcpy(p->inner_dst, &ip->daddr, 4);
        l4 = in + ip->ihl * 4;
    } else {
        struct ipv6hdr *ip6 = in;
        if ((void *)(ip6 + 1) > end)
            return;
        p->inner_proto = ip6->nexthdr;
        __builtin_memcpy(p->inner_src, &ip6->saddr, 16);
        __builtin_memcpy(p->inner_dst, &ip6->daddr, 16);
        l4 = ip6 + 1;
    }
    __u8 *h = l4;
    if ((void *)(h + 8) > end)
        return;
    if (is_icmp_echo(p->inner_proto, h[0])) {
        p->inner_sport = p->inner_dport = bpf_ntohs(*(__u16 *)(h + 4));
    } else {
        p->inner_sport = bpf_ntohs(*(__u16 *)h);
        p->inner_dport = bpf_ntohs(*(__u16 *)(h + 2));
    }
    p->has_inner = 1;
}

/* Returns 0 on parsed packet (p->family == 0 if non-IP), -1 if malformed -> drop. */
static __always_inline int parse(void *data, void *end, struct pkt *p) {
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end)
        return -1;
    __u16 proto = eth->h_proto;
    void *l3 = eth + 1;
#pragma unroll
    for (int i = 0; i < LFW_MAX_VLAN_TAGS; i++) {
        if (proto != bpf_htons(ETH_P_8021Q) && proto != bpf_htons(ETH_P_8021AD))
            break;
        if (l3 + 4 > end)
            return -1;
        proto = *(__u16 *)(l3 + 2);
        if (p->vlan_tags < 2)
            p->vlan_ids[p->vlan_tags] = bpf_ntohs(*(__u16 *)l3) & 0x0FFF;
        l3 += 4;
        p->vlan_tags++;
    }
    if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD))
        return -1; /* > LFW_MAX_VLAN_TAGS tags: fail-closed */

    void *l4;
    if (proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = l3;
        if ((void *)(ip + 1) > end || ip->ihl < 5)
            return -1;
        p->family = 4;
        p->proto = ip->protocol;
        p->len = clamp_len(bpf_ntohs(ip->tot_len), l3, end);
        __builtin_memcpy(p->src, &ip->saddr, 4);
        __builtin_memcpy(p->dst, &ip->daddr, 4);
        if (ip->frag_off & bpf_htons(0x1FFF)) {
            p->ip_frag = 1; /* non-initial fragment: no L4 ports (S11) */
            return 0;
        }
        l4 = l3 + ip->ihl * 4;
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = l3;
        if ((void *)(ip6 + 1) > end)
            return -1;
        p->family = 6;
        p->len = clamp_len((__u32)bpf_ntohs(ip6->payload_len) + sizeof(*ip6), l3, end);
        __builtin_memcpy(p->src, &ip6->saddr, 16);
        __builtin_memcpy(p->dst, &ip6->daddr, 16);
        __u8 next = ip6->nexthdr;
        void *h = ip6 + 1;
#pragma unroll
        for (int i = 0; i < LFW_MAX_IPV6_EXT; i++) {
            if (next != IPPROTO_HOPOPTS && next != IPPROTO_ROUTING && next != IPPROTO_DSTOPTS &&
                next != IPPROTO_FRAGMENT && next != IPPROTO_AH)
                break;
            __u8 *ext = h;
            if ((void *)(ext + 8) > end)
                return -1;
            if (next == IPPROTO_FRAGMENT) {
                __u16 off = bpf_ntohs(*(__u16 *)(ext + 2)) & 0xFFF8;
                next = ext[0];
                h = ext + 8;
                if (off) {
                    p->proto = next;
                    p->ip_frag = 1;
                    return 0;
                }
                continue;
            }
            __u32 len = next == IPPROTO_AH ? ((__u32)ext[1] + 2) * 4 : ((__u32)ext[1] + 1) * 8;
            next = ext[0];
            h = ext + len;
        }
        if (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING || next == IPPROTO_DSTOPTS ||
            next == IPPROTO_FRAGMENT || next == IPPROTO_AH)
            return -1; /* extension header chain too long */
        p->proto = next;
        l4 = h;
    } else {
        return 0;
    }

    if (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP || p->proto == IPPROTO_SCTP || p->proto == IPPROTO_DCCP) {
        __u16 *ports = l4;
        if ((void *)(ports + 2) > end)
            return 0;
        p->sport = bpf_ntohs(ports[0]);
        p->dport = bpf_ntohs(ports[1]);
        __u8 *tcp = l4;
        if (p->proto == IPPROTO_TCP && (void *)(tcp + 14) <= end)
            p->tcp_flags = tcp[13];
    } else if (p->proto == IPPROTO_ICMP || p->proto == IPPROTO_ICMPV6) {
        __u8 *ic = l4;
        if ((void *)(ic + 8) > end)
            return 0;
        p->icmp_type = ic[0];
        p->icmp_code = ic[1];
        if (is_icmp_echo(p->proto, ic[0]))
            p->sport = p->dport = bpf_ntohs(*(__u16 *)(ic + 4));
        else if (is_icmp_error(p->proto, ic[0]))
            parse_inner(ic + 8, end, p);
    }
    return 0;
}

#endif /* LFWALL_XDP_BPF_PARSE_H */
