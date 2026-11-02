// SPDX-License-Identifier: GPL-2.0
/*
 * lfwall — programme XDP générique (ingress), piloté par les maps (xdp/abi.h).
 *
 * Sémantique (3.7) : chaîne la plus spécifique (ifindex, puis « toutes »),
 * parcours séquentiel borné des entrées ; premier verdict concret gagnant ;
 * le premier match inspect devient candidat et le scan continue ; en fin de
 * scan : verdict concret > candidat inspect (cache LRU, sinon on-miss +
 * remontée ring buffer) > policy.
 *
 * Générations : familles de maps en map-in-map (5.1), slot actif lu une fois
 * par paquet dans `lfw_active`.
 *
 * ⚠ État actuel (stub, section 6 non rédigée) :
 *  - `state` et `conns` dépendent des tables de flows (D1-a, hook TC egress
 *    non écrit) : une entrée qui les utilise ne matche jamais ;
 *  - token buckets par CPU (approximation : budget × nb CPU) ;
 *  - routes (3.11) et hook egress (TC) non câblés ;
 *  - IPv6 : pas de parcours des en-têtes d'extension.
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "xdp/abi.h"

char LICENSE[] SEC("license") = "GPL";

/* --- Maps ------------------------------------------------------------------ */

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} lfw_active SEC(".maps");

/* Familles compilées : ARRAY_OF_MAPS[LFW_GEN_SLOTS] (5.1). Les gabarits
 * internes fixent type, clés, valeurs et drapeaux ; le démon crée à chaque
 * reload des maps internes de même forme, dimensionnées au contenu. */
#define GEN_FAMILY(name, map_type, key_t, value_t, flags)                  \
    struct name##_inner {                                                 \
        __uint(type, map_type);                                           \
        __uint(max_entries, 1);                                           \
        __uint(map_flags, flags);                                         \
        __type(key, key_t);                                               \
        __type(value, value_t);                                           \
    };                                                                    \
    struct {                                                              \
        __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);                         \
        __uint(max_entries, LFW_GEN_SLOTS);                               \
        __type(key, __u32);                                               \
        __array(values, struct name##_inner);                             \
    } name SEC(".maps");

GEN_FAMILY(lfw_chains, BPF_MAP_TYPE_HASH, struct lfw_chain_key, struct lfw_chain, 0)
GEN_FAMILY(lfw_entries, BPF_MAP_TYPE_ARRAY, __u32, struct lfw_entry, LFW_INNER_ARRAY_FLAGS)
GEN_FAMILY(lfw_limits, BPF_MAP_TYPE_ARRAY, __u32, struct lfw_limit, LFW_INNER_ARRAY_FLAGS)
GEN_FAMILY(lfw_cidrs, BPF_MAP_TYPE_LPM_TRIE, struct lfw_lpm_key, __u8, LFW_INNER_LPM_FLAGS)
GEN_FAMILY(lfw_ports, BPF_MAP_TYPE_HASH, struct lfw_portmap_key, __u64, 0)
GEN_FAMILY(lfw_routes, BPF_MAP_TYPE_ARRAY, __u32, struct lfw_route, LFW_INNER_ARRAY_FLAGS)

/* Sets dynamiques : hors génération ; valeur = expiration (ns, 0 = jamais). */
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

/* État GCRA des `limit` (TAT, ns) : partagé entre CPU — la limite est par
 * règle, pas par CPU (3.6). */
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

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 262144);
    __type(key, struct lfw_flow_key);
    __type(value, struct lfw_cached_verdict);
} lfw_verdicts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 << 20);
} lfw_events SEC(".maps");

/* Pertes du ring buffer (exposées par `stats`). */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} lfw_ring_drops SEC(".maps");

/* --- Paquet ----------------------------------------------------------------- */

struct pkt {
    __u8 family; /* 4, 6 ou 0 (non IP) */
    __u8 proto;
    __u16 sport, dport;
    __u16 len;   /* taille IP totale */
    __u8 src[16];
    __u8 dst[16];
};

#define LFW_MAX_VLAN_TAGS 2   /* 802.1Q, et 802.1ad (QinQ) en externe */
#define LFW_MAX_IPV6_EXT 6    /* en-têtes d'extension parcourus avant le L4 */

/* Retour : 0 = paquet analysé (p->family == 0 si non IP), -1 = malformé ou
 * non analysable → drop (fail-closed : jamais d'évaluation sur un protocole
 * deviné). */
static __always_inline int parse(struct xdp_md *ctx, struct pkt *p) {
    void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > end)
        return -1;
    __u16 proto = eth->h_proto;
    void *l3 = eth + 1;
    /* Étiquettes VLAN : sans ce parcours, une trame QinQ passerait comme
     * « non IP » sans être filtrée. */
#pragma unroll
    for (int i = 0; i < LFW_MAX_VLAN_TAGS; i++) {
        if (proto != bpf_htons(ETH_P_8021Q) && proto != bpf_htons(ETH_P_8021AD))
            break;
        if (l3 + 4 > end)
            return -1;
        proto = *(__u16 *)(l3 + 2);
        l3 += 4;
    }
    if (proto == bpf_htons(ETH_P_8021Q) || proto == bpf_htons(ETH_P_8021AD))
        return -1; /* plus de LFW_MAX_VLAN_TAGS étiquettes */

    void *l4;
    if (proto == bpf_htons(ETH_P_IP)) {
        struct iphdr *ip = l3;
        if ((void *)(ip + 1) > end || ip->ihl < 5)
            return -1;
        p->family = 4;
        p->proto = ip->protocol;
        p->len = bpf_ntohs(ip->tot_len);
        __builtin_memcpy(p->src, &ip->saddr, 4);
        __builtin_memcpy(p->dst, &ip->daddr, 4);
        if (ip->frag_off & bpf_htons(0x1FFF))
            return 0; /* fragment non initial : pas de ports */
        l4 = l3 + ip->ihl * 4;
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = l3;
        if ((void *)(ip6 + 1) > end)
            return -1;
        p->family = 6;
        p->len = bpf_ntohs(ip6->payload_len) + sizeof(*ip6);
        __builtin_memcpy(p->src, &ip6->saddr, 16);
        __builtin_memcpy(p->dst, &ip6->daddr, 16);
        /* En-têtes d'extension : le protocole matché est celui du L4, pas le
         * premier `nexthdr` — sinon un Hop-by-Hop devant TCP contournerait
         * toute règle `tcp dport …`. */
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
                /* Fragment non initial : pas d'en-tête L4 → pas de ports. */
                __u16 off = bpf_ntohs(*(__u16 *)(ext + 2)) & 0xFFF8;
                next = ext[0];
                h = ext + 8;
                if (off) {
                    p->proto = next;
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
            return -1; /* chaîne d'extensions trop longue */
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
    }
    return 0;
}

/* --- Matchers --------------------------------------------------------------- */

static __always_inline int in_cidr_set(void *map, __u32 set_id, const struct pkt *p, const __u8 *addr, int dyn) {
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

/* Set statique : un lookup dans la bitmap, quelle que soit la taille des plages. */
static __always_inline int in_port_bitmap(void *map, __u32 set_id, __u16 port) {
    struct lfw_portmap_key k = {.set_id = set_id, .word = port >> 6};
    __u64 *bits = bpf_map_lookup_elem(map, &k);
    return bits && (*bits >> (port & 63)) & 1;
}

static __always_inline int in_dyn_port_set(__u32 set_id, __u16 port) {
    struct lfw_port_key k = {.set_id = set_id, .port = port};
    __u64 *exp = bpf_map_lookup_elem(&lfw_dyn_ports, &k);
    return exp && (*exp == 0 || *exp > bpf_ktime_get_ns());
}

/* Résultat d'un champ, négation appliquée. */
#define FIELD(bit, cond)                                    \
    if (e->match_mask & (bit)) {                            \
        int ok_ = (cond);                                   \
        if (e->neg_mask & (bit))                            \
            ok_ = !ok_;                                     \
        if (!ok_)                                           \
            return 0;                                       \
    }

static __always_inline int entry_matches(const struct lfw_entry *e, const struct pkt *p, __u32 gen) {
    /* Maps internes de la génération : relues ici plutôt que transmises, le
     * verifier suit mieux un pointeur de map frais qu'un pointeur sauvegardé
     * sur la pile de l'appelant de bpf_loop. */
    void *cidrs = bpf_map_lookup_elem(&lfw_cidrs, &gen);
    void *ports = bpf_map_lookup_elem(&lfw_ports, &gen);
    if (!cidrs || !ports)
        return 0;

    /* D1 non tranché : pas de table de flows → state/conns ne matchent jamais. */
    if (e->match_mask & (LFW_F_STATE | LFW_F_CONNS))
        return 0;
    if ((e->match_mask & (LFW_F_SRC | LFW_F_DST)) && !p->family)
        return 0;

    FIELD(LFW_F_PROTO, p->proto == e->proto)
    FIELD(LFW_F_SRC, (e->flags & LFW_E_DYN_SRC) ? in_cidr_set(&lfw_dyn_cidrs, e->src_set, p, p->src, 1)
                                                : in_cidr_set(cidrs, e->src_set, p, p->src, 0))
    FIELD(LFW_F_DST, (e->flags & LFW_E_DYN_DST) ? in_cidr_set(&lfw_dyn_cidrs, e->dst_set, p, p->dst, 1)
                                                : in_cidr_set(cidrs, e->dst_set, p, p->dst, 0))
    FIELD(LFW_F_SPORT, e->sport_set ? ((e->flags & LFW_E_DYN_SPORT) ? in_dyn_port_set(e->sport_set, p->sport)
                                                                    : in_port_bitmap(ports, e->sport_set, p->sport))
                                    : (p->sport >= e->sport_lo && p->sport <= e->sport_hi))
    FIELD(LFW_F_DPORT, e->dport_set ? ((e->flags & LFW_E_DYN_DPORT) ? in_dyn_port_set(e->dport_set, p->dport)
                                                                    : in_port_bitmap(ports, e->dport_set, p->dport))
                                    : (p->dport >= e->dport_lo && p->dport <= e->dport_hi))
    FIELD(LFW_F_LEN, p->len >= e->len_lo && p->len <= e->len_hi)
    return 1;
}

#define LFW_GCRA_RETRIES 4

/* GCRA : 1 si le paquet est dans le budget (et le compte), 0 sinon. Sous
 * contention extrême (CAS perdu LFW_GCRA_RETRIES fois), le paquet est
 * considéré hors budget : la règle ne matche pas, jamais de dépassement. */
static __always_inline int take_token(__u32 rule_id, __u32 gen) {
    void *limits = bpf_map_lookup_elem(&lfw_limits, &gen);
    if (!limits)
        return 1;
    struct lfw_limit *l = bpf_map_lookup_elem(limits, &rule_id);
    __u64 *tat = bpf_map_lookup_elem(&lfw_buckets, &rule_id);
    if (!l || !tat || !l->interval_ns)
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

static __always_inline void count(__u32 id, __u16 len) {
    struct counter *c = bpf_map_lookup_elem(&lfw_stats, &id);
    if (c) {
        c->packets++;
        c->bytes += len;
    } else {
        struct counter init = {1, len};
        bpf_map_update_elem(&lfw_stats, &id, &init, BPF_NOEXIST);
    }
}

static __always_inline void emit(struct xdp_md *ctx, const struct pkt *p, __u8 type, __u8 verdict, __u32 rule_id,
                                 __u32 gen) {
    struct lfw_event *ev = bpf_ringbuf_reserve(&lfw_events, sizeof(*ev), 0);
    if (!ev) {
        __u32 zero = 0;
        __u64 *drops = bpf_map_lookup_elem(&lfw_ring_drops, &zero);
        if (drops)
            (*drops)++;
        return;
    }
    ev->ts_ns = bpf_ktime_get_ns();
    ev->rule_id = rule_id;
    ev->ifindex = ctx->ingress_ifindex;
    ev->generation = gen;
    ev->type = type;
    ev->verdict = verdict;
    ev->hook = LFW_INGRESS;
    ev->proto = p->proto;
    ev->family = p->family;
    __builtin_memcpy(ev->src, p->src, 16);
    __builtin_memcpy(ev->dst, p->dst, 16);
    ev->sport = p->sport;
    ev->dport = p->dport;
    ev->len = p->len;
    ev->slice_len = 0;
    if (type == 1) {
        void *data = (void *)(long)ctx->data, *end = (void *)(long)ctx->data_end;
        __u32 n = end - data;
        if (n > LFW_SLICE_MAX)
            n = LFW_SLICE_MAX;
        /* Le verifier doit voir 1 ≤ n ≤ LFW_SLICE_MAX sur le registre passé au
         * helper. Une comparaison ne suffit pas : clang la fait sur une copie
         * (ou sur `end != data`) et la borne est perdue (« invalid zero-sized
         * read »). Le masque + 1 prouve l'intervalle par l'arithmétique, sur le
         * registre même ; n ∈ [1, LFW_SLICE_MAX] est inchangé par l'opération. */
        _Static_assert((LFW_SLICE_MAX & (LFW_SLICE_MAX - 1)) == 0, "LFW_SLICE_MAX doit être une puissance de 2");
        if (n > 0) {
            barrier_var(n);
            n = ((n - 1) & (LFW_SLICE_MAX - 1)) + 1;
            if (bpf_xdp_load_bytes(ctx, 0, ev->slice, n) == 0)
                ev->slice_len = n;
        }
    }
    bpf_ringbuf_submit(ev, 0);
}

/* --- Scan de chaîne (bpf_loop) ---------------------------------------------- */

struct scan {
    const struct pkt *p;
    __u32 first, n, gen;
    __s32 verdict;      /* -1 tant qu'aucun verdict concret */
    __u32 rule_id;
    __u16 flags;
    __u32 candidate;    /* rule_id du premier match inspect, 0 sinon */
    __u16 cand_flags;
    __u32 cand_ttl;
    __u32 last_rule;    /* une règle épuisée par son limit saute ses autres entrées */
};

static long scan_one(__u32 i, void *arg) {
    struct scan *s = arg;
    if (i >= s->n)
        return 1;
    __u32 idx = s->first + i;
    /* Clé sur la pile du callback, pas dans le cadre de l'appelant. */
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
    /* limit : au-delà du budget, la règle est non matchante (sémantique nftables). */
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
    s->rule_id = e->rule_id;
    s->flags = e->flags;
    return 1;
}

static __always_inline int to_xdp(__u8 verdict) {
    return verdict == LFW_ALLOW ? XDP_PASS : XDP_DROP;
}

SEC("xdp")
int lfw_xdp(struct xdp_md *ctx) {
    struct pkt p = {};
    if (parse(ctx, &p) < 0)
        return XDP_DROP;
    /* Pare-feu IP : ARP et autres trames non IP passent (sinon `policy drop`
     * casserait la résolution de voisins). */
    if (!p.family)
        return XDP_PASS;

    __u32 zero = 0;
    __u32 *active = bpf_map_lookup_elem(&lfw_active, &zero);
    __u32 gen = active ? *active : 0;
    /* Un paquet est évalué entièrement par la génération lue ici (5.1). */
    void *chains = bpf_map_lookup_elem(&lfw_chains, &gen);
    if (!chains)
        return XDP_PASS; /* aucune génération chargée : programme pas encore armé */

    struct lfw_chain_key key = {.ifindex = ctx->ingress_ifindex, .hook = LFW_INGRESS};
    struct lfw_chain *chain = bpf_map_lookup_elem(chains, &key);
    if (!chain) {
        key.ifindex = 0;
        chain = bpf_map_lookup_elem(chains, &key);
    }
    if (!chain)
        return XDP_DROP; /* défaut fixe du hook ingress (3.4, D8) */

    struct scan s = {.p = &p, .first = chain->first_entry, .n = chain->n_entries, .gen = gen, .verdict = -1};
    if (s.n > LFW_MAX_SCAN * 64)
        s.n = LFW_MAX_SCAN * 64;
    bpf_loop(s.n, scan_one, &s, 0);

    if (s.verdict >= 0) {
        count(s.rule_id, p.len);
        if (s.flags & LFW_E_LOG)
            emit(ctx, &p, 0, s.verdict, s.rule_id, gen);
        return to_xdp(s.verdict);
    }

    if (s.candidate) {
        count(s.candidate, p.len);
        struct lfw_flow_key fk = {.family = p.family, .proto = p.proto, .sport = p.sport, .dport = p.dport};
        __builtin_memcpy(fk.src, p.src, 16);
        __builtin_memcpy(fk.dst, p.dst, 16);
        struct lfw_cached_verdict *cv = bpf_map_lookup_elem(&lfw_verdicts, &fk);
        if (cv && cv->generation == gen && cv->expires_ns > bpf_ktime_get_ns())
            return to_xdp(cv->verdict);
        emit(ctx, &p, 1, LFW_INSPECT, s.candidate, gen);
        return (s.cand_flags & LFW_E_ONMISS_ALLOW) ? XDP_PASS : XDP_DROP;
    }

    count(chain->policy_id, p.len);
    if (chain->policy_verdict == LFW_INSPECT) {
        if (!(chain->policy_flags & LFW_E_LIMIT) || take_token(chain->policy_limit, gen))
            emit(ctx, &p, 1, LFW_INSPECT, 0, gen);
        return (chain->policy_flags & LFW_E_ONMISS_ALLOW) ? XDP_PASS : XDP_DROP;
    }
    if (chain->policy_flags & LFW_E_LOG)
        emit(ctx, &p, 0, chain->policy_verdict, 0, gen);
    return to_xdp(chain->policy_verdict);
}
