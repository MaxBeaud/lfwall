// SPDX-License-Identifier: GPL-2.0
/*
 * Active `reject` response forging (SPEC 10.1): TCP RST or ICMP(v6)
 * destination-unreachable, rewritten in place without variable adjust_head
 * or stack reply buffers (verifier 512 B combined-stack limit).
 */
#ifndef LFWALL_XDP_BPF_REJECT_H
#define LFWALL_XDP_BPF_REJECT_H

#include "xdp/bpf_maps.h"
#include "xdp/bpf_parse.h"

__attribute__((noinline)) static int reject_send(struct xdp_md *ctx, const struct pkt *p, __u8 kind) {
    /* S3 defense-in-depth: never forge on VLAN-tagged frames (offsets shifted). */
    if (p->vlan_tags)
        return XDP_DROP;
    const int is_tcp = p->proto == IPPROTO_TCP;
    const int want_rst = kind == 1 || (kind == 0 && is_tcp);
    const int v4 = p->family == 4;
    const __u32 hdr = v4 ? 20 : 40;
    const __u32 l4 = want_rst ? 20 : (v4 ? 36 : 56);
    const __u32 need = 14 + hdr + l4;
    __u8 *data = (__u8 *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;

    /* Read all fields from the original packet into scalars before writing. */
    const __u8 *oe = data;
    if ((const void *)(oe + 14 + hdr) > end)
        return XDP_DROP;
    const __u8 *oh = oe + 14;
    const __u32 oihl4 = v4 ? ((*(volatile __u8 *)oh) & 0x0F) * 4 : 40;
    const __u8 *otcp = oh + oihl4;
    if ((const void *)(otcp + (want_rst ? 20 : 8)) > end)
        return XDP_DROP;

    const __u32 m0 = *(volatile __u32 *)(oe + 0);
    const __u32 m1 = *(volatile __u32 *)(oe + 4);
    const __u32 m2 = *(volatile __u32 *)(oe + 8);
    __u32 asrc[4], adst[4];
    if (v4) {
        asrc[0] = *(volatile __u32 *)(oh + 16);
        adst[0] = *(volatile __u32 *)(oh + 12);
    } else {
#pragma unroll
        for (__u32 i = 0; i < 4; i++) {
            asrc[i] = *(volatile __u32 *)(oh + 24 + 4 * i);
            adst[i] = *(volatile __u32 *)(oh + 8 + 4 * i);
        }
    }
    __u16 osport = 0, odport = 0;
    __u32 oseq = 0, oack = 0;
    __u8 ofl = 0;
    /* M3: copy the invoking L3 header + first 8 bytes of L4 BEFORE overwriting
     * `nh`/`l4p` in place so ICMP(v6) errors quote the original packet. */
    __u8 orig_ip[40] = {};
    __u8 orig_l4[8] = {};
    if (want_rst) {
        odport = *(__u16 *)(otcp + 0);
        osport = *(__u16 *)(otcp + 2);
        oseq = bpf_ntohl(*(volatile __u32 *)(otcp + 4));
        oack = bpf_ntohl(*(volatile __u32 *)(otcp + 8));
        ofl = *(volatile __u8 *)(otcp + 13);
    } else {
        if (v4)
            __builtin_memcpy(orig_ip, oh, 20);
        else
            __builtin_memcpy(orig_ip, oh, 40);
        __builtin_memcpy(orig_l4, otcp, 8);
    }

    /* Fail-closed if incoming frame is smaller than the forged reply. */
    if ((void *)(data + need) > end)
        return XDP_DROP;
    __u8 *nh = data + 14;
    __u8 *l4p = nh + hdr;
    if ((void *)(l4p + l4) > end)
        return XDP_DROP;

    /* Swap L2 MACs in place. */
    *(volatile __u32 *)(data + 0) = (m1 >> 16) | (m2 << 16);
    *(volatile __u16 *)(data + 4) = (__u16)(m2 >> 16);
    *(volatile __u16 *)(data + 6) = (__u16)m0;
    *(volatile __u16 *)(data + 8) = (__u16)(m0 >> 16);
    *(volatile __u16 *)(data + 10) = (__u16)m1;
    *(__u16 *)(data + 12) = v4 ? bpf_htons(ETH_P_IP) : bpf_htons(ETH_P_IPV6);

    const __u8 icmp_code = kind == 3 ? 1 : 3;
    if (v4) {
        struct iphdr *ip = (void *)nh;
        ip->version = 4;
        ip->ihl = 5;
        ip->tos = 0;
        ip->tot_len = bpf_htons(hdr + l4);
        ip->id = 0;
        ip->frag_off = 0;
        ip->ttl = 64;
        ip->protocol = want_rst ? IPPROTO_TCP : IPPROTO_ICMP;
        *(__u32 *)&ip->saddr = asrc[0];
        *(__u32 *)&ip->daddr = adst[0];
        ip->check = 0;
        ip->check = bpf_htons(csum_fold(csum_add(0, ip, sizeof(*ip))));

        if (want_rst) {
            struct tcphdr *tcp = (void *)l4p;
            __builtin_memset(tcp, 0, 20);
            tcp->source = osport;
            tcp->dest = odport;
            tcp->window = 0;
            tcp->urg_ptr = 0;
            if ((ofl & TCPF_SYN) && !(ofl & TCPF_ACK)) {
                tcp->ack_seq = bpf_htonl(oseq + 1);
                tcp->seq = 0;
                tcp->ack = 1;
            } else {
                tcp->seq = bpf_htonl(oack);
                tcp->ack_seq = 0;
                tcp->ack = 0;
            }
            tcp->rst = 1;
            tcp->doff = 5;
            __u32 c = csum_add(0, &ip->saddr, 8);
            c += IPPROTO_TCP;
            c += l4;
            tcp->check = 0;
            c = csum_add(c, tcp, l4);
            tcp->check = bpf_htons(csum_fold(c));
        } else {
            __u8 *ic = l4p;
            *(volatile __u32 *)(ic + 4) = 0;
            ic[0] = 3;
            ic[1] = icmp_code;
            *(__u16 *)(ic + 2) = 0;
            __builtin_memcpy(ic + 8, orig_ip, 20);
            __builtin_memcpy(ic + 28, orig_l4, 8);
            const __u32 c = csum_add(0, ic, l4);
            *(__u16 *)(ic + 2) = bpf_htons(csum_fold(c));
        }
    } else {
        *(volatile __u32 *)nh = bpf_htonl(0x60000000);
        *(__u16 *)(nh + 4) = bpf_htons(l4);
        nh[6] = want_rst ? IPPROTO_TCP : IPPROTO_ICMPV6;
        nh[7] = 64;
#pragma unroll
        for (__u32 i = 0; i < 4; i++) {
            *(volatile __u32 *)(nh + 8 + 4 * i) = asrc[i];
            *(volatile __u32 *)(nh + 24 + 4 * i) = adst[i];
        }
        if (want_rst) {
            struct tcphdr *tcp = (void *)l4p;
            __builtin_memset(tcp, 0, 20);
            tcp->source = osport;
            tcp->dest = odport;
            tcp->window = 0;
            tcp->urg_ptr = 0;
            if ((ofl & TCPF_SYN) && !(ofl & TCPF_ACK)) {
                tcp->ack_seq = bpf_htonl(oseq + 1);
                tcp->seq = 0;
                tcp->ack = 1;
            } else {
                tcp->seq = bpf_htonl(oack);
                tcp->ack_seq = 0;
                tcp->ack = 0;
            }
            tcp->rst = 1;
            tcp->doff = 5;
            __u32 c = csum_add(0, nh + 8, 32);
            c += l4;
            c += IPPROTO_TCP;
            tcp->check = 0;
            c = csum_add(c, tcp, l4);
            tcp->check = bpf_htons(csum_fold(c));
        } else {
            __u8 *ic = l4p;
            *(volatile __u32 *)(ic + 4) = 0;
            ic[0] = 1;
            ic[1] = kind == 3 ? 1 : 4;
            *(__u16 *)(ic + 2) = 0;
            __builtin_memcpy(ic + 8, orig_ip, 40);
            __builtin_memcpy(ic + 48, orig_l4, 8);
            __u32 c = csum_add(0, nh + 8, 32);
            c += l4;
            c += IPPROTO_ICMPV6;
            c = csum_add(c, ic, l4);
            *(__u16 *)(ic + 2) = bpf_htons(csum_fold(c));
        }
    }
    return bpf_redirect(ctx->ingress_ifindex, 0);
}

#endif /* LFWALL_XDP_BPF_REJECT_H */
