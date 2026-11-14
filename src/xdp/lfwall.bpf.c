// SPDX-License-Identifier: GPL-2.0
/*
 * lfwall — programmes génériques pilotés par les maps (xdp/abi.h) : XDP en
 * ingress, TC en egress, table de flows partagée (`state`, `conns`, 6.2).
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
 * Routage (3.11) : les routes (routeset) sont évaluées AVANT les chaînes ; la
 * première matchante marque le paquet (sortie + next-hop) sans l'arrêter ; à
 * l'issue des chaînes, une acceptation (définitive ou provisoire) applique la
 * marque — bpf_fib_lookup + réécriture L2 + bpf_redirect — un drop jamais.
 * Non câblé : offload NIC (6.1).
 */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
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

/* Époque monotone : génération du cache de verdicts (abi.h), distincte du slot. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} lfw_epoch SEC(".maps");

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
    __type(key, struct lfw_verdict_key);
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

/* Table de flows (6.2) : hors génération — un reload n'oublie pas les
 * connexions établies. HASH (et non LRU) : une pression de flows usurpés ne
 * doit jamais évincer la flow d'une connexion établie — les nouvelles
 * créations échouent en premier (fail-closed), l'expurgation paresseuse des
 * flows expirées se fait à la lookup (ct_find). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, LFW_MAX_FLOWS);
    __type(key, struct lfw_flow_key);
    __type(value, struct lfw_flow);
} lfw_flows SEC(".maps");

/* `conns` : GCRA par (règle, IP source). HASH (et non LRU) : le jeton d'un
 * client légitime n'est jamais évincé. À saturation (audit S2), toute source
 * sans jeton est traitée « au-delà du seuil » (fail-closed, cf. conns_over). */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, LFW_MAX_CONNS_KEYS);
    __type(key, struct lfw_conns_key);
    __type(value, __u64);
} lfw_conns SEC(".maps");

/* --- Paquet ----------------------------------------------------------------- */

struct pkt {
    __u8 family;     /* 4, 6 ou 0 (non IP) */
    __u8 proto;
    __u8 tcp_flags;
    __u8 state;      /* lfw_ct_state, calculé par ct_classify() */
    __u8 vlan_tags;  /* 802.1Q/ad traversés par parse() (routage : v1 sans VLAN) */
    __u16 vlan_ids[2]; /* tags externe/interne ; 0 = absent (0 n'est pas un id valide) */
    __u8 ip_frag;    /* fragment non initial (matchers `fragment`) */
    __u8 icmp_type, icmp_code;
    __u16 sport, dport; /* ICMP echo : identifiant dans les deux */
    __u32 len;       /* taille L3 totale, bornée à la trame réelle (S13) ; l'en-tête
                      * lié lui-même (tot_len/payload_len) est suivi par l'émetteur */
    __u8 src[16];
    __u8 dst[16];
    /* Erreur ICMP : 5-tuple de l'en-tête cité (pour `related`). */
    __u8 has_inner;
    __u8 inner_proto;
    __u16 inner_sport, inner_dport;
    __u8 inner_src[16];
    __u8 inner_dst[16];
};

#define TCPF_FIN 0x01
#define TCPF_SYN 0x02
#define TCPF_RST 0x04
#define TCPF_ACK 0x10

static __always_inline int is_icmp_echo(__u8 proto, __u8 type) {
    return (proto == IPPROTO_ICMP && (type == 8 || type == 0)) ||
           (proto == IPPROTO_ICMPV6 && (type == 128 || type == 129));
}

static __always_inline int is_icmp_error(__u8 proto, __u8 type) {
    return (proto == IPPROTO_ICMP && (type == 3 || type == 4 || type == 5 || type == 11 || type == 12)) ||
           (proto == IPPROTO_ICMPV6 && type >= 1 && type <= 4);
}

/* S13 (audit) : la longueur suivie par le matcher `len` n'est jamais celle de
 * l'en-tête (tot_len/payload_len — champs contrôlés par l'émetteur, CWE-190)
 * mais la réalité de la trame : la valeur déclarée est plafonnée au dernier
 * octet réellement présent derrière le début de l'en-tête IP (le bord l3
 * couvre donc les options v4 : l'ihl n'intervient pas). La somme v6 (payload_len + 40) est calculée en 32 bits — un
 * jumbogram (payload 65535 → 65575) ne s'enroule plus autour de 38-39, comme
 * observé avant la correction. */
static __always_inline __u32 clamp_len(__u32 declared, const __u8 *l3, const __u8 *end) {
    const __u32 real = (__u32)(end - l3);
    return declared < real ? declared : real;
}

/* En-tête IP cité par une erreur ICMP (sans parcours d'extensions IPv6) :
 * 5-tuple dans p->inner_*. Rien si tronqué. */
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

#define LFW_MAX_VLAN_TAGS 2   /* 802.1Q, et 802.1ad (QinQ) en externe */
#define LFW_MAX_IPV6_EXT 6    /* en-têtes d'extension parcourus avant le L4 */

/* Retour : 0 = paquet analysé (p->family == 0 si non IP), -1 = malformé ou
 * non analysable → drop (fail-closed : jamais d'évaluation sur un protocole
 * deviné). */
static __always_inline int parse(void *data, void *end, struct pkt *p) {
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
        if (p->vlan_tags < 2)
            p->vlan_ids[p->vlan_tags] = bpf_ntohs(*(__u16 *)l3) & 0x0FFF; /* VID 12 bits */
        l3 += 4;
        p->vlan_tags++;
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
        p->len = clamp_len(bpf_ntohs(ip->tot_len), l3, end); /* S13 : plafonnée à la trame (l'ihl de l'émetteur est respecté par l3) */
        __builtin_memcpy(p->src, &ip->saddr, 4);
        __builtin_memcpy(p->dst, &ip->daddr, 4);
        if (ip->frag_off & bpf_htons(0x1FFF)) {
            p->ip_frag = 1; /* fragment non initial : pas de ports */
            return 0;
        }
        l4 = l3 + ip->ihl * 4;
    } else if (proto == bpf_htons(ETH_P_IPV6)) {
        struct ipv6hdr *ip6 = l3;
        if ((void *)(ip6 + 1) > end)
            return -1;
        p->family = 6;
        /* S13 : la somme est en 32 bits puis plafonnée à la trame — un
         * payload 65535 (jumbogram) donnait 65575, enroulé en 39 en __u16. */
        p->len = clamp_len((__u32)bpf_ntohs(ip6->payload_len) + sizeof(*ip6), l3, end);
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
                    p->ip_frag = 1; /* fragment non initial : pas de ports —
                                     * symétrique du chemin IPv4 (test_firewall :
                                     * test_fragment_matcher v6) */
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
        __u8 *tcp = l4;
        if (p->proto == IPPROTO_TCP && (void *)(tcp + 14) <= end)
            p->tcp_flags = tcp[13];
    } else if (p->proto == IPPROTO_ICMP || p->proto == IPPROTO_ICMPV6) {
        __u8 *ic = l4;
        if ((void *)(ic + 8) > end)
            return 0;
        p->icmp_type = ic[0]; /* matcher `icmp type … code …` */
        p->icmp_code = ic[1];
        if (is_icmp_echo(p->proto, ic[0]))
            p->sport = p->dport = bpf_ntohs(*(__u16 *)(ic + 4)); /* identifiant : même flow aller/retour */
        else if (is_icmp_error(p->proto, ic[0]))
            parse_inner(ic + 8, end, p);
    }
    return 0;
}

/* --- Table de flows (6.2) ------------------------------------------------------ */

/* Clé canonique : extrémités ordonnées par (adresse, port). Renvoie 1 si
 * l'émetteur (a, ap) est l'extrémité « a » de la clé. */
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

static __always_inline __u64 ct_timeout(const struct lfw_flow *f, __u8 proto) {
    if (f->closing)
        return LFW_CT_CLOSING_NS;
    if (proto == IPPROTO_TCP && f->replied)
        return LFW_CT_TCP_ESTABLISHED_NS;
    return LFW_CT_OTHER_NS;
}

/* Flow vivante, ou NULL (absente ou expirée — supprimée au passage). */
static __always_inline struct lfw_flow *ct_find(struct lfw_flow_key *k, __u64 now) {
    struct lfw_flow *f = bpf_map_lookup_elem(&lfw_flows, k);
    if (f && now - f->last_ns > ct_timeout(f, k->proto)) {
        bpf_map_delete_elem(&lfw_flows, k);
        return NULL;
    }
    return f;
}

/* État du paquet (6.2) : new = flow absente, ou sans réponse encore ;
 * established = vue dans les deux sens ; related = erreur ICMP citant une
 * flow connue ; invalid = TCP non-SYN (ou SYN+ACK/RST) sans flow, ou erreur
 * ICMP sans flow. Un fragment non initial n'a pas de ports : il est classé
 * comme un premier paquet (TCP → invalid). */
static __always_inline void ct_classify(struct pkt *p, __u64 now) {
    struct lfw_flow_key k = {};
    if (p->has_inner) {
        canon(p->family, p->inner_proto, p->inner_src, p->inner_sport, p->inner_dst, p->inner_dport, &k);
        p->state = ct_find(&k, now) ? LFW_CT_RELATED : LFW_CT_INVALID;
        return;
    }
    const int fwd = canon(p->family, p->proto, p->src, p->sport, p->dst, p->dport, &k);
    const struct lfw_flow *f = ct_find(&k, now);
    if (f)
        p->state = (fwd != f->orig_is_a || f->replied) ? LFW_CT_ESTABLISHED : LFW_CT_NEW;
    else if (p->proto == IPPROTO_TCP && (!(p->tcp_flags & TCPF_SYN) || (p->tcp_flags & (TCPF_ACK | TCPF_RST))))
        p->state = LFW_CT_INVALID;
    else
        p->state = LFW_CT_NEW;
}

/* Acceptation définitive : crée ou rafraîchit la flow. Jamais pour un paquet
 * invalid ou related (une erreur ICMP n'ouvre pas de flow). Retourne
 * l'entrée (mise à jour ou créée), NULL si rien n'est stocké — le chemin NAT
 * (10.2) y inscrit son mapping juste après. */
static __always_inline struct lfw_flow *ct_accept(const struct pkt *p, __u64 now) {
    if (p->state & (LFW_CT_INVALID | LFW_CT_RELATED))
        return NULL;
    struct lfw_flow_key k = {};
    const int fwd = canon(p->family, p->proto, p->src, p->sport, p->dst, p->dport, &k);
    const __u8 closing = p->proto == IPPROTO_TCP && (p->tcp_flags & (TCPF_FIN | TCPF_RST));
    struct lfw_flow *f = bpf_map_lookup_elem(&lfw_flows, &k);
    if (f) {
        f->last_ns = now;
        if (fwd != f->orig_is_a)
            f->replied = 1;
        if (closing)
            f->closing = 1;
        return f;
    }
    const struct lfw_flow nf = {.last_ns = now, .orig_is_a = fwd, .closing = closing};
    if (bpf_map_update_elem(&lfw_flows, &k, &nf, BPF_NOEXIST))
        return NULL; /* table pleine : création refusée, fail-closed (6.2) */
    return bpf_map_lookup_elem(&lfw_flows, &k);
}

/* --- reject (10.1) : réponse forgée renvoyée à l'émetteur --------------------- */

static __always_inline __u16 csum_add(__u32 c, const void *data, __u32 len) {
    const __u8 *b = data;
    while (len > 1) {
        c += (__u16)b[0] << 8 | b[1];
        b += 2;
        len -= 2;
    }
    if (len)
        c += (__u16)b[0] << 8;
    return c;
}

static __always_inline __u16 csum_fold(__u32 c) {
    c = (c & 0xFFFF) + (c >> 16);
    c = (c & 0xFFFF) + (c >> 16);
    return (__u16)~c;
}


/* --- NAT IPv4 (10.2) ----------------------------------------------------------- */

/* Somme de contrôle : remplacement incrémental (RFC 1624, eq. 3 : HC' =
 * ~(~HC + ~m + m'), repli de csum_fold). L'arithmétique est faite sur les 16
 * bits tels qu'ils sont stockés : l'addition et le repli décalé sont
 * invariants par échange d'octets, donc les champs partent sans bpf_ntohs et
 * reviennent tels quels. Aucune boucle : le verifier refuse une longueur
 * variable, et un recalcul complet exigerait de parcourir un en-tête à l'ihl
 * variable. Reutilise le repli de csum_add/csum_fold (voir reject_send). */
static __always_inline __u16 csum_replace2(__u16 check, __u16 old, __u16 new) {
    const __u32 c = (__u32)(~check & 0xFFFF) + (__u32)(~old & 0xFFFF) + (__u32)new;
    return csum_fold(c);
}

/* Mot de 32 bits (adresse IPv4 : deux mots successifs). */
static __always_inline __u16
csum_replace4(__u16 check, __u32 old, __u32 new) {
    const __u32 c = (__u32)(~check & 0xFFFF) + (__u32)(~(old & 0xFFFF) & 0xFFFF) +
                    (__u32)(~(old >> 16) & 0xFFFF) + (new & 0xFFFF) + (new >> 16);
    return csum_fold(c);
}

/* Extrémités égales sur 16 octets (le « tail » au-delà de l'IPv4 est nul des
 * deux côtés : p->src copie 4 octets sur 16 zéros, canon() copie 16). */
static __always_inline int addr16_eq(const __u8 *a, const __u8 *b) {
#pragma unroll
    for (int i = 0; i < 16; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

/* Chaîne du site (hook, ifindex), repli « toutes interfaces » puis sentinelle
 * `default` (M3, qui ne porte jamais de NAT : nat_kind = 0). NULL = aucune —
 * donc aucune clause NAT. */
static __always_inline struct lfw_chain *chain_lookup(__u32 ifindex, __u32 hook) {
    const __u32 zero = 0;
    __u32 *active = bpf_map_lookup_elem(&lfw_active, &zero);
    const __u32 gen = active ? *active
                                          : 0;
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

/* Port source NAT (10.2) : le port d'origine s'il est libre — ou déjà le nôtre
 * (paquets suivants de la même flux) — sinon sondage linéaire borné. 0 = aucun
 * port : deux flux distincts ne partagent jamais une entrée (sinon la réponse
 * de l'un serait dé-NATée vers l'autre, exactement le « misrouté » de
 * l'audit item 12). */
#define LFW_NAT_PORT_MIN 1024
#define LFW_NAT_PORT_TRIES 8

static __always_inline __u16 nat_pick_port(const struct pkt *p, const __u8 nat_ip[16]) {
    __u16 port = p->sport < LFW_NAT_PORT_MIN ? ( __u16)LFW_NAT_PORT_MIN : p->sport;
    struct lfw_flow_key k = {};
#pragma unroll
    for (int i = 0; i < LFW_NAT_PORT_TRIES; i++) {
        canon(p->family, p->proto, nat_ip, port, p->dst, p->dport, &k);
        const struct lfw_flow *f = bpf_map_lookup_elem(&lfw_flows, &k);
        if (!f)
            return port; /* libre */
        if (f->nat && f->nat_sport == p->sport && addr16_eq(f->nat_src, p->src))
            return port; /* déjà la nôtre : reprise, mapping stable */
        port = port < 65535 ? port + 1
                            : ( __u16)LFW_NAT_PORT_MIN;
    }
    return 0;
}

/* SNAT (10.2) : appliqué à l'issue d'un verdict ACCEPT, sur les en-têtes du
 * paquet lui-même (TC : skb->data est modifiable, la partie lue par parse()
 * a été tirée en linéaire par bpf_skb_pull_data). La clé de la table de flows
 * est le tuple « tel qu'il part sur le fil » — p->src/p->sport deviennent la
 * source NATée, et l'origine repart dans `out` pour être enregistrée dans
 * l'entrée (lfw_flow.nat_src/nat_sport).
 *
 * Retour : 1 = traduit, 0 = rien à faire (pas de NAT sur la chaîne), -1 =
 * impossible (fail-closed : le paquet est tombé — jamais émis non traduit, ce
 * qui publierait une adresse interne sur la patte externe). */
struct nat_orig {
    __u8 src[16];   /* source d'origine, avant SNAT (IPv4 : 4 octets) */
    __u16 sport;    /* port (ou id ICMP) d'origine, ordre hôte */
};

/* Remplace la source IPv4 du paquet : adresse dans l'en-tête IP (somme IP),
 * puis port ou identifiant ICMP (somme L4). Les bornes sont re-dérivées ici
 * comme le fait reject_send — le NAT exige un L4 lisible, jamais un port
 * deviné. Retour : 1 = traduit, -1 = impossible (fail-closed). */
/* Traduction source (10.2) — DEUX varietes selon la pile :
 *  - XDP : la trame est directement modifiable (écritures directes);
 *  - TC/skb : écritures directes interdites au vérificateur — passage par
 *    bpf_skb_store_bytes (RECOMPUTE_CSUM pour la somme IP) et
 *    bpf_l4_csum_replace (pseudo-en-tête pour l'adresse ; sans pour le port,
 *    qui est dans le corps L4). Somme ICMP sans pseudo-en-tête.
 * `p->src`/`p->sport` portent le tuple émis (clé de la flow) au retour. */
static __always_inline int nat_rewrite_xdp(struct xdp_md *ctx, struct pkt *p, const struct lfw_chain *chain,
                                           struct nat_orig *out) {
    __u8 *data = (__u8 *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;
    /* L3 à 14 + 4*étiquettes (tags ∈ 0..2, garanti par parse()) : le masque
     * & 3 donne la même borne au verifier sans élargir l'intervalle réel. */
    __u8 *ip = data + 14 + ((__u32)p->vlan_tags & 3) * 4;
    if ((void *)(ip + sizeof(struct iphdr)) > end)
        return -1;
    const __u32 ihl = ((*(volatile __u8 *)ip) & 0x0F) * 4;
    if (ihl < sizeof(struct iphdr))
        return -1;
    __u8 *l4 = ip + ihl;

    const __u32 old_saddr = *(volatile __u32 *)(ip + 12);
    /* nat_ip est stocké tel qu'à émettre (big-endian), copy direct. */
    const __u32 new_saddr = *(__u32 *)&chain->nat_ip[0];
    __u16 old_port16 = 0, new_port16 = 0; /* tels que stockés (big-endian) */
    __u16 *check = NULL;                  /* somme L4 à corriger ; NULL = icmp */

    if (p->proto == IPPROTO_ICMP && p->icmp_type == 8) {
        /* Echo ICMP : l'identifiant tient lieu de ports (6.2). La somme ICMP
         * couvre le message entier, sans pseudo-en-tête. */
        if ((void *)(l4 + 8) > end)
            return -1;
        old_port16 = *(__u16 *)(l4 + 4);
        new_port16 = bpf_htons(nat_pick_port(p, chain->nat_ip));
        if (!new_port16)
            return -1;
        check = (__u16 *)(l4 + 2);
        *(__u16 *)(l4 + 4) = new_port16;
        p->sport = p->dport = bpf_ntohs(new_port16);
    } else if (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP) {
        /* The sum field must be readable AND rewritable: UDP 6..7, TCP
         * 16..17 (v4). Bounding the ports alone is not enough for the
         * verifier. SCTP/DCCP (sums at offsets 8 and 12) are not
         * translated: fail-closed, dropped below. */
        const int is_udp = p->proto == IPPROTO_UDP;
        if ((void *)(l4 + (is_udp ? 8U : 18U)) > end)
            return -1; /* truncated L4: no reliable checksum, dropped */
        old_port16 = *(__u16 *)l4;        new_port16 = bpf_htons(nat_pick_port(p, chain->nat_ip));
        if (!new_port16)
            return -1; /* no free port: never emit without mapping */
        check = (__u16 *)(l4 + (is_udp ? 6 : 16));
        if (is_udp && !*check)
            return -1; /* UDP without sum: no update possible */
        *(__u16 *)l4 = new_port16;
        p->sport = bpf_ntohs(new_port16);
    } else {
        return -1; /* L4 sans port traduisible : fail-closed */
    }

    /* 1) l'adresse : somme IP puis pseudo-en-tête de la somme L4 ; 2) le port :
     * mot source de la somme L4. Chaque aide repart de la somme courante, les
     * deux corrections s'additionnent donc proprement. */
    *(volatile __u32 *)(ip + 12) = new_saddr;
    struct iphdr *iph = (void *)ip;
    iph->check = csum_replace4(iph->check, old_saddr, new_saddr);
    if (check) {
        *check = csum_replace4(*check, old_saddr, new_saddr);
        *check = csum_replace2(*check, old_port16, new_port16);
    }
    __builtin_memcpy(p->src, chain->nat_ip, 4); /* tuple de clé = tuple émis */
    return 1;
}

static __always_inline int nat_rewrite(struct __sk_buff *skb, struct pkt *p, const struct lfw_chain *chain,
                                       struct nat_orig *out) {
    void *end = (void *)(long)skb->data_end;
    __u8 *data = (__u8 *)(long)skb->data;
    /* L3 à 14 + 4*étiquettes (tags ∈ 0..2, garanti par parse()) : le masque
     * & 3 donne la même borne au verifier sans élargir l'intervalle réel.
     * Les aides skb prennent l'offset depuis skb->data (MAC incluse) : la
     * même valeur sert de borne de lecture et d'offset d'écriture. */
    const __u32 mac = 14 + ((__u32)p->vlan_tags & 3) * 4;
    const __u8 *ip = data + mac;
    if ((void *)(ip + sizeof(struct iphdr)) > end)
        return -1; /* lecture directe bornée ; les écritures passent par les helpers */
    const __u32 ihl = ((*(volatile __u8 *)ip) & 0x0F) * 4;
    if (ihl < sizeof(struct iphdr))
        return -1;
    const __u32 l4 = mac + ihl; /* ≤ 14+8+60 : borné, l'offset reste dans les bornes du helper */

    const __u32 old_saddr = *(volatile __u32 *)(ip + 12);
    /* nat_ip est stocké tel qu'à émettre (big-endian) : copie direct. */
    const __u32 new_saddr = *(__u32 *)&chain->nat_ip[0];
    __u16 old_port16 = 0, new_port16 = 0; /* tels que stockés (big-endian) */
    __u16 check_off = 0, port_off = 0;

    if (p->proto == IPPROTO_ICMP && p->icmp_type == 8) {
        /* Echo ICMP : l'identifiant tient lieu de ports (6.2) ; la somme
         * ICMP couvre le message entier, sans pseudo-en-tête. */
        if ((void *)(ip + ihl + 8) > end)
            return -1;
        old_port16 = *(__u16 *)(ip + ihl + 4);
        new_port16 = bpf_htons(nat_pick_port(p, chain->nat_ip));
        if (!new_port16)
            return -1; /* aucun port libre : jamais d'émission sans mapping */
        check_off = l4 + 2;
        port_off = l4 + 4;
        p->sport = p->dport = bpf_ntohs(new_port16);
    } else if (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP) {
        /* Sum field bound (UDP 6..7, TCP 16..17), same reasoning as the
         * XDP variant; the helpers write at these offsets too. */
        const int is_udp = p->proto == IPPROTO_UDP;
        if ((void *)(ip + ihl + (is_udp ? 8U : 18U)) > end)
            return -1; /* truncated L4: no reliable checksum, dropped */
        old_port16 = *(__u16 *)(ip + ihl);
        new_port16 = bpf_htons(nat_pick_port(p, chain->nat_ip));
        if (!new_port16)
            return -1; /* no free port: never emit without mapping */
        check_off = l4 + (is_udp ? 6 : 16);
        if (is_udp && !*(__u16 *)(ip + ihl + 6))
            return -1; /* UDP without sum: no update possible */
        port_off = l4;
        p->sport = bpf_ntohs(new_port16);
    } else {
        return -1; /* L4 sans port traduisible : fail-closed */
    }

    /* 1) l'adresse : la somme IP recalculée par le noyau (RECOMPUTE_CSUM)… */
    if (bpf_skb_store_bytes(skb, mac + 12, &new_saddr, sizeof new_saddr, BPF_F_RECOMPUTE_CSUM))
        return -1;
    /* …la pseudo-en-tête L4 : différence d'adresse (flag PSEUDO_HDR) ; 2) le
     * port : corps L4, sans pseudo (mot source de la somme). Le port est
     * écrit APRÈS la somme : la lecture du corps par le helper n'en dépend
     * pas (les offsets sont indépendants), l'ordre garde les bornes les
     * mêmes. */
    if (p->proto != IPPROTO_ICMP) {
        if (bpf_l4_csum_replace(skb, check_off, old_saddr, new_saddr, BPF_F_PSEUDO_HDR))
            return -1;
    }
    if (bpf_l4_csum_replace(skb, check_off, old_port16, new_port16, 0))
        return -1;
    if (bpf_skb_store_bytes(skb, port_off, &new_port16, sizeof new_port16, 0))
        return -1;
    __builtin_memcpy(p->src, chain->nat_ip, 4); /* tuple de clé = tuple émis */
    return 1;
}

/* SNAT (10.2) : appliqué à l'issue d'un verdict ACCEPT. Remplit `out` avec le
 * tuple d'origine dès la lecture (avant toute écriture), puis retourne :
 *   1 = traduit (p->src/p->sport portent désormais la source NATée),
 *   0 = rien à faire (la chaîne ne NAT pas),
 *  -1 = impossible : paquet tombé (fail-closed — jamais émis non traduit, ce
 *       qui publierait une adresse interne sur la patte externe). */
/* noinline : le scratch de réécriture (nat_orig, clés des tentatives de
 * ports) reste dans son cadre propre — inliné dans lfw_tc_egress, la chaîne
 * appelante + decide + callback dépasse les 512 combinés du vérificateur
 * (même motif que decide/reject_send/forward_marked). */
__attribute__((noinline)) static int nat_snat(struct __sk_buff *skb, struct pkt *p, __u32 ifindex,
                                    struct nat_orig *out) {
    out->sport = p->sport;
    __builtin_memcpy(out->src, p->src, 16);

    const struct lfw_chain *chain = chain_lookup(ifindex, LFW_EGRESS);
    if (!chain || chain->nat_kind == LFW_NAT_NONE)
        return 0; /* la chaîne ne NAT pas : paquet inchangé */
    if (p->family != 4)
        return -1; /* 10.2 : NAT IPv4 seulement — non traduisible = tombé */
    if (p->has_inner)
        return -1; /* erreur ICMP citant une autre en-tête : pas de flow (6.2) */
    if (p->ip_frag)
        return -1; /* fragment non initial : ports absents, pas de clé fiable */
    return nat_rewrite(skb, p, chain, out);
}

/* SNAT sur la pile XDP (10.2) : un paquet REDIRIGÉ (3.11) quitte via
 * ndo_xdp_xmit — il n'emprunte jamais le qdisc, donc jamais le hook TC où vit
 * nat_snat(). Sans ce chemin, un masquerade routeur (10.2 « bâti sur le
 * forwarding (3.11) ») ne traduirait rien en mode natif. */
__attribute__((noinline)) static int nat_snat_xdp(struct xdp_md *ctx, struct pkt *p, __u32 ifindex,
                                                  struct nat_orig *out) {
    out->sport = p->sport;
    __builtin_memcpy(out->src, p->src, 16);

    const struct lfw_chain *chain = chain_lookup(ifindex, LFW_EGRESS);
    if (!chain || chain->nat_kind == LFW_NAT_NONE)
        return 0; /* la chaîne ne NAT pas : paquet inchangé */
    if (p->family != 4)
        return -1; /* 10.2 : NAT IPv4 seulement — non traduisible = tombé */
    if (p->has_inner)
        return -1; /* erreur ICMP citant une autre en-tête : pas de flow (6.2) */
    if (p->ip_frag)
        return -1; /* fragment non initial : ports absents, pas de clé fiable */
    return nat_rewrite_xdp(ctx, p, chain, out);
}

/* Marque laissée par la première route matchante (évaluée avant les chaînes,
 * 3.7.1) ; appliquée seulement sur un verdict d'acceptation. */
struct route_mark {
    __u32 out_ifindex;
    __u32 route_id;  /* id de la route (lfw_route.match.rule_id) — stats 7.3 */
    __u8 gw_family; /* 0 = next-hop résolu par la FIB (destination directe) */
    __u8 gw[16];
    __u8 gw_mac[6]; /* résolu au chargement (table de voisins) — informatif v1 */
};

struct route_scan {
    const struct pkt *p;
    __u32 in_ifindex, gen;
    struct route_mark *mark;
};

/* Grattoir par CPU : marque de routage + tuple fil du dé-NAT (10.2). Le cadre
 * de lfw_xdp ne peut pas porter route_mark + le tuple fil tout en restant
 * vivant à travers decide() : la chaîne lfw_xdp + decide + callback bpf_loop
 * dépasse les 512 octets combinés du vérificateur. Softirq non préemptible
 * par CPU et un seul utilisateur (le hook ingress) : une cellule par CPU
 * suffit, aucun verrou. Carte interne (non épinglée) : état transitoire du
 * paquet, rien à conserver entre générations. */
struct lfw_mark {
    struct route_mark rm; /* première route matchante (3.11) */
    __u8 wire_dst[16];    /* tuple fil de la réponse NATée — clé de la flow */
    __u16 wire_dport;
    /* Stade pour xnat_forward (appelé avec ≤ 5 registres d'arguments BPF :
     * tout le reste passe par la cellule, pas par la pile du hook). */
    __u64 now;
    __u8 d, dnat;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct lfw_mark);
} lfw_mark SEC(".maps");

/* Réponse dé-NATée (10.2) : dst = adresse NAT, dport = port NAT. La flow est
 * cherchée par le tuple « tel qu'il est arrivé » — c'est la clé de la table.
 *
 * AUDIT PART 6 item 12 : l'entrée NAT vit dans lfw_flows, pas ailleurs. Une
 * flow absente (jamais créée, expirée ou évacuée avec la table) signifie que
 * le mapping n'existe PLUS : rien n'est réécrit, donc aucune livraison vers
 * un hôte interne ne reste possible par notre fait — pas de résurrection, pas
 * de réacheminement. Le paquet est ensuite voté normalement par la chaîne
 * ingress (fail-closed sur une patte externe en `policy drop`).
 *
 * `m` rapporte le tuple fil (adresse NAT — la clé de la table, pour
 * rafraîchir la flow comme l'egress l'a créée) ; le tuple d'origine est porté
 * par p après réécriture (règles, FIB, livraison au noyau). Retour : 1 =
 * dé-NATé, 0 = rien (flow absente ou non NATée, pas une réponse, ou paquet
 * illisible). */
__attribute__((noinline)) static int nat_dnat(void *data, void *end, struct pkt *p, __u64 now,
                                    struct lfw_mark *m) {
    if (p->family != 4 || p->has_inner || p->ip_frag)
        return 0;
    __builtin_memcpy(m->wire_dst, p->dst, 16);
    m->wire_dport = p->dport;

    struct lfw_flow_key k = {};
    canon(p->family, p->proto, p->src, p->sport, p->dst, p->dport, &k);
    const struct lfw_flow *f = ct_find(&k, now);
    if (!f || !f->nat)
        return 0; /* mapping absent ou non NATé : RIEN n'est récrit */
    /* L'extrémité NAT de la clé est celle de l'initiateur (orig_is_a) ; une
     * réponse arrive depuis l'autre. Sans ce contrôle, un paquet émis depuis
     * l'adresse NAT vers le distant serait récrit à tort. */
    const __u8 *nat_addr = f->orig_is_a ? k.src : k.dst;
    const __u16 nat_port = f->orig_is_a ? k.sport : k.dport;
    if (p->dport != nat_port || !addr16_eq(p->dst, nat_addr))
        return 0;

    /* Réécriture vers l'origine : dst (somme IP puis pseudo-en-tête), puis
     * dport / identifiant ICMP (mot destination de la somme L4). */
    __u8 *ip = data + 14 + ((__u32)p->vlan_tags & 3) * 4;
    if ((void *)(ip + sizeof(struct iphdr)) > end)
        return 0; /* illisible : pas de réécriture, la chaîne votera */
    const __u32 ihl = ((*(volatile __u8 *)ip) & 0x0F) * 4;
    if (ihl < sizeof(struct iphdr))
        return 0;
    __u8 *l4 = ip + ihl;
    const __u32 old_daddr = *(volatile __u32 *)(ip + 16);
    /* nat_src est stocké tel qu'à émettre (big-endian), copie directe. */
    const __u32 new_daddr = *(__u32 *)&f->nat_src[0];
    const __u16 new_port16 = bpf_htons(f->nat_sport);
    __u16 *check = NULL;

    if (p->proto == IPPROTO_ICMP && p->icmp_type == 0) {
        /* Réponse echo : identifiant = ports (6.2), somme ICMP sans pseudo. */
        if ((void *)(l4 + 8) > end)
            return 0;
        check = (__u16 *)(l4 + 2);
        *(__u16 *)(l4 + 4) = new_port16;
        p->sport = p->dport = f->nat_sport;
    } else if (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP ||
               p->proto == IPPROTO_SCTP || p->proto == IPPROTO_DCCP) {
        if ((void *)(l4 + 4) > end)
            return 0;
        const int is_udp = p->proto == IPPROTO_UDP;
        check = (__u16 *)(l4 + (is_udp ? 6 : 16));
        if (is_udp && !*check)
            return 0; /* UDP sans somme : rien à corriger, inchangé */
        *(__u16 *)(l4 + 2) = new_port16;
        p->dport = f->nat_sport;
    } else {
        return 0;
    }

    *(volatile __u32 *)(ip + 16) = new_daddr;
    struct iphdr *iph = (void *)ip;
    iph->check = csum_replace4(iph->check, old_daddr, new_daddr);
    if (check) {
        *check = csum_replace4(*check, old_daddr, new_daddr);
        *check = csum_replace2(*check, (__u16)(m->wire_dport << 8) | (__u16)(m->wire_dport >> 8),
                               new_port16);
    }
    __builtin_memcpy(p->dst, f->nat_src, 4); /* tuple de clé = tuple d'origine */
    return 1;
}

/* Rafraîchissement de la flow NATée par une réponse dé-NATée et acceptée.
 * La clé reste le tuple fil (celui posé par l'egress) : accepter sous le
 * tuple d'origine créerait une seconde flow vers l'hôte interne, contournant
 * le mapping (et sa péremption). Mapping évacué entre-temps : rien à
 * rafraîchir, la prochaine réponse sera dé-NATée… jamais (fail-closed). */
__attribute__((noinline)) static void nat_flow_refresh(const struct lfw_mark *m, const struct pkt *p,
                                             __u64 now) {
    struct lfw_flow_key k = {};
    canon(p->family, p->proto, p->src, p->sport, m->wire_dst, m->wire_dport, &k);
    struct lfw_flow *f = bpf_map_lookup_elem(&lfw_flows, &k);
    if (!f || !f->nat)
        return; /* mapping évacué : pas de résurrection (audit PART 6 item 12) */
    f->last_ns = now;
    f->replied = 1;
    if (p->proto == IPPROTO_TCP && (p->tcp_flags & (TCPF_FIN | TCPF_RST)))
        f->closing = 1;
}

/* `conns N/fenêtre` : plus de N créations de flows par la même IP source dans
 * la fenêtre. GCRA (comme `limit`) : chaque paquet new avance le TAT d'un
 * intervalle ; le matcher réussit si TAT − now dépasse la fenêtre. Les
 * paquets des flows existantes lisent l'état sans le faire avancer.
 * Saturation de lfw_conns (audit S2, CWE-400) : une clé absente ne peut plus
 * être créée (HASH sans éviction, BPF_NOEXIST échoue) — on retourne « au-delà
 * du seuil » (S2 option 1, fail-closed, sémantique nftables « table full,
 * dropping packet ») : la règle conns continue de protéger, les paquets d'une
 * source fraîche reçoivent le verdict de la règle au lieu de la contourner.
 * Aucun jeton n'est consommé (pas de TAT) ; la GCRA exacte par source reste
 * applicable tant que la table n'est pas pleine. Coût : une branche. */
static __always_inline int conns_over(const struct lfw_entry *e, const struct pkt *p) {
    struct lfw_conns_key k = {.rule_id = e->rule_id, .family = p->family};
    __builtin_memcpy(k.addr, p->src, 16);
    __u64 *tat = bpf_map_lookup_elem(&lfw_conns, &k);
    if (!tat) {
        /* Distinction (S2) : clé déjà présente = chemin normal (avance GCRA
         * ci-dessous) ; clé absente = tentative de création. L'insertion
         * NOEXIST échoue quand la table est pleine (saturée par des sources
         * usurpées) : fail-closed — « au-delà du seuil », sans consommer de
         * jeton (mauvaise direction aujourd'hui = fail-open, la règle cessait
         * de matcher pendant le flood et la règle était contournée). */
        const __u64 zero = 0;
        bpf_map_update_elem(&lfw_conns, &k, &zero, BPF_NOEXIST);
        tat = bpf_map_lookup_elem(&lfw_conns, &k);
        if (!tat)
            return 1; /* table pleine : le verdict de la règle s'applique */
    }
    const __u64 now = bpf_ktime_get_ns();
    const __u64 window = (__u64)e->conns_window_s * 1000000000ULL;
    const __u64 count = e->conns_count ? e->conns_count : 1;
    __u64 interval = window / count;
    if (!interval)
        interval = 1;
    const __u64 old = *(volatile __u64 *)tat;
    __u64 t = old > now ? old : now;
    if (p->state & LFW_CT_NEW) {
        t += interval;
        /* Une seule tentative : sous contention, une création peut ne pas
         * être comptée (sous-estimation bornée). Chemin normal : jamais de
         * faux positif — le seul cas « au-delà du seuil » pour une table
         * non pleine est une vraie rafale ; table pleine : fail-closed. */
        __sync_val_compare_and_swap(tat, old, t);
    }
    return t - now > window;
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
    /* S13 : `len` évalue la taille réellement reçue (clamp_len), jamais la
     * revendication d'un en-tête contrôlé par l'émetteur. */
    FIELD(LFW_F_LEN, p->len >= e->len_lo && p->len <= e->len_hi)
    FIELD(LFW_F_STATE, (p->state & e->state_mask) != 0)
    FIELD(LFW_F_TCPFLAGS, (p->tcp_flags & e->tcp_mask) == e->tcp_value)
    FIELD(LFW_F_ICMP, p->icmp_type == e->icmp_type && (e->icmp_code == 0xFF || p->icmp_code == e->icmp_code))
    FIELD(LFW_F_FRAG, p->ip_frag)
    /* VLAN (v7) : vlan_ids[0] = tag externe, [1] = C-tag interne ; 0 = non taggé.
     * `vlan none` compile en plage 0..0. Les sets sont les bitmaps de ports. */
    FIELD(LFW_F_VLAN, e->vlan_set ? in_port_bitmap(ports, e->vlan_set, p->vlan_ids[0])
                                   : (p->vlan_ids[0] >= e->vlan_lo && p->vlan_ids[0] <= e->vlan_hi))
    FIELD(LFW_F_CVLAN, e->cvlan_set ? in_port_bitmap(ports, e->cvlan_set, p->vlan_ids[1])
                                    : (p->vlan_ids[1] >= e->cvlan_lo && p->vlan_ids[1] <= e->cvlan_hi))
    /* En dernier : `conns` fait avancer un compteur, seulement si tous les
     * autres champs de l'entrée ont matché. */
    FIELD(LFW_F_CONNS, conns_over(e, p))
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

static __always_inline void count(__u32 id, __u32 len) {
    struct counter *c = bpf_map_lookup_elem(&lfw_stats, &id);
    if (c) {
        c->packets++;
        c->bytes += len;
    } else {
        struct counter init = {1, len};
        bpf_map_update_elem(&lfw_stats, &id, &init, BPF_NOEXIST);
    }
}

/* `tc` est une constante à chaque site d'appel (fonctions inline) : la
 * branche du mauvais type de programme est éliminée à la compilation, le
 * verifier ne voit jamais un helper XDP dans le programme TC ni l'inverse. */
static __always_inline void emit(void *ctx, const int tc, __u32 ifindex, const struct pkt *p, __u8 type, __u8 verdict,
                                 __u32 rule_id, __u32 epoch) {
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
    /* S13 : l'ABI journalise la taille sur __u16 — on sature (trames > 64 Ko,
     * GRO) au lieu d'enrouler ; le matching `len` est déjà fait plus haut sur
     * la valeur réelle 32 bits. */
    ev->len = p->len > 0xFFFF ? 0xFFFF : (__u16)p->len;
    ev->slice_len = 0;
    if (type == 1) {
        __u32 n;
        if (tc) {
            n = ((struct __sk_buff *)ctx)->len; /* bpf_skb_load_bytes lit aussi la partie non linéaire */
        } else {
            struct xdp_md *x = ctx;
            n = (__u32)((void *)(long)x->data_end - (void *)(long)x->data);
        }
        if (n > LFW_SLICE_MAX)
            n = LFW_SLICE_MAX;
        /* S13 : la slice reste bornée par la trame réelle (ctx), jamais par
         * `p->len` — le buffer slice couvre L2+L3+… (décalage Ethernet). Pour
         * le verifier : une comparaison ne suffit pas — clang la fait sur une
         * copie (ou sur `end != data`) et la borne est perdue (« invalid
         * zero-sized read »). Le masque + 1 prouve l'intervalle 1 ≤ n ≤
         * LFW_SLICE_MAX par l'arithmétique, sur le registre même. */
        _Static_assert((LFW_SLICE_MAX & (LFW_SLICE_MAX - 1)) == 0, "LFW_SLICE_MAX doit être une puissance de 2");
        if (n > 0) {
            barrier_var(n);
            n = ((n - 1) & (LFW_SLICE_MAX - 1)) + 1;
            const long rc = tc ? bpf_skb_load_bytes(ctx, 0, ev->slice, n) : bpf_xdp_load_bytes(ctx, 0, ev->slice, n);
            if (rc == 0)
                ev->slice_len = n;
        }
    }
    /* 7.3 : remontée — un événement inspect effectivement poussé dans le ring
     * (les pertes de réservation sont comptées à part, lfw_ring_drops). `type`
     * est une constante à chaque site d'appel : la branche disparaît sur les
     * événements `log`. Compté après le submit : seul un événement réellement
     * publié est une remontée. */
    bpf_ringbuf_submit(ev, 0);
    if (type == 1)
        count(LFW_STAT_UPLOAD, p->len);
}

/* --- Routage (3.11) ---------------------------------------------------------- */

static long route_one(__u32 i, void *arg) {
    struct route_scan *s = arg;
    /* Clé sur la pile du callback, pas dans le cadre de l'appelant (même
     * remarque que scan_one : le verifier suit mieux un pointeur frais). */
    const __u32 gen = s->gen;
    void *routes = bpf_map_lookup_elem(&lfw_routes, &gen);
    if (!routes)
        return 1;
    /* L'interne est dimensionné exactement au contenu (5.1) : la première
     * entrée absente marque la fin — le scan s'arrête, même en l'absence de
     * correspondance. */
    const struct lfw_route *r = bpf_map_lookup_elem(routes, &i);
    if (!r)
        return 1;
    if (!r->out_ifindex)
        return 0; /* entrée jamais remplie */
    if (r->in_ifindex && r->in_ifindex != s->in_ifindex)
        return 0;
    if (!entry_matches(&r->match, s->p, gen))
        return 0;
    /* Première route matchante l'emporte (3.11) : marque sans arrêter le
     * paquet — les chaînes sont évaluées normalement. */
    s->mark->out_ifindex = r->out_ifindex;
    s->mark->route_id = r->match.rule_id; /* id de la route, posé par le compilateur */
    s->mark->gw_family = r->gw_family;
    __builtin_memcpy(s->mark->gw, r->gw, sizeof s->mark->gw);
    __builtin_memcpy(s->mark->gw_mac, r->gw_mac, sizeof s->mark->gw_mac);
    return 1;
}

static __always_inline void route_lookup(const struct pkt *p, __u32 in_ifindex, __u32 gen,
                                         struct route_mark *mark) {
    struct route_scan s = {.p = p, .in_ifindex = in_ifindex, .gen = gen, .mark = mark};
    bpf_loop(LFW_MAX_ROUTES, route_one, &s, 0);
}

/* Application de la marque (3.11) : FIB (next-hop = passerelle si définie,
 * sinon destination), réécriture L2, redirection. Tout échec (pas de voisin,
 * FIB en désaccord avec la route, trames VLAN) retombe sur le routage noyau
 * (XDP_PASS) : jamais de trou noir à cause du programme. */
/* `out_ifindex`, `route_id`, `gw_family` et `gw` passés par valeur : un
 * conteneur complet (route_mark) resterait vivant sur la pile de lfw_xdp
 * pendant NEWTON… tout decide() et gonflerait le cadre au-delà de la limite
 * verifier (bpf_loop empile son callback : caller + callback ≤ 512). */
/* noinline : le scratch FIB (struct bpf_fib_lookup) et les copies L2 restent
 * dans le cadre du sous-programme — inliné, ils gonflent celui de lfw_xdp et
 * la chaîne lfw_xdp + decide + scan_one dépasse 512 combinés (échec verifier
 * « combined stack size »). Même motif que decide/reject_send. */
__attribute__((noinline)) static int forward_marked(struct xdp_md *ctx, const struct pkt *p,
                                          __u32 out_ifindex, __u32 route_id, __u8 gw_family, const __u8 *gw) {
    if (p->vlan_tags)
        return XDP_PASS; /* réécriture L2 multi-étiquettes : hors v1 */
    struct bpf_fib_lookup pfmt = {};
    pfmt.family = p->family;
    pfmt.l4_protocol = p->proto;
    pfmt.ifindex = ctx->ingress_ifindex;
    if (p->family == 4) {
        __builtin_memcpy(&pfmt.ipv4_src, p->src, 4);
        __builtin_memcpy(&pfmt.ipv4_dst, gw_family == 4 ? gw : p->dst, 4);
    } else {
        __builtin_memcpy(pfmt.ipv6_src, p->src, 16);
        __builtin_memcpy(pfmt.ipv6_dst, gw_family == 6 ? gw : p->dst, 16);
    }
    const int rc = bpf_fib_lookup(ctx, &pfmt, sizeof pfmt, BPF_FIB_LOOKUP_DIRECT);
    if (rc != BPF_FIB_LKUP_RET_SUCCESS || pfmt.ifindex != (int)out_ifindex)
        return XDP_PASS; /* pas de voisin, ou FIB en désaccord : le noyau décide */
    void *data = (void *)(long)ctx->data;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > (void *)(long)ctx->data_end)
        return XDP_PASS;
    __builtin_memcpy(eth->h_dest, pfmt.dmac, ETH_ALEN);
    __builtin_memcpy(eth->h_source, pfmt.smac, ETH_ALEN);
    const int redir = bpf_redirect(pfmt.ifindex, 0);
    /* 7.3 : redirection par route — comptée seulement si le paquet part
     * réellement (un repli XDP_PASS laisse le routage au noyau, donc aucune
     * redirection à attribuer à la route). */
    if (redir == XDP_REDIRECT)
        count(LFW_STAT_REDIRECT_BASE + route_id, p->len);
    return redir;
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
    __u8 rej_kind;      /* kind du reject courant (règle ou policy) */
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
    s->rej_kind = e->reject_kind;
    s->rule_id = e->rule_id;
    s->flags = e->flags;
    return 1;
}

/* Issue de l'évaluation : refus, acceptation définitive, acceptation
 * provisoire (`on-miss allow`, la décision appartient au démon), ou refus
 * actif `reject` (10.1 : réponse RST/ICMP forgée). Seule une acceptation
 * définitive crée ou rafraîchit une flow. */
enum decision { DECIDE_DROP = 0, DECIDE_ACCEPT = 1, DECIDE_PROVISIONAL = 2, DECIDE_REJECT = 3 };

static __always_inline enum decision accept_if(__u8 verdict) {
    if (verdict == LFW_ALLOW)
        return DECIDE_ACCEPT;
    if (verdict == LFW_REJECT)
        return DECIDE_REJECT;
    return DECIDE_DROP;
}

/* --- reject (10.1) : réponse forgée renvoyée à l'émetteur --------------------- */

/* Forge la réponse (RST TCP si proto TCP et kind auto/tcp-reset, sinon ICMP
 * port-unreachable / admin-prohibited) et la renvoie sur l'interface
 * d'arrivée, EN RÉÉCRIVANT LE PAQUET EN PLACE (aucun headroom requis).
 * Retourne l'action XDP (XDP_DROP si le paquet original est illisible ou trop
 * petit pour la réponse — fail-closed).
 *
 * Toutes les lectures du paquet original passent dans des scalaires AVANT la
 * première écriture ; la citation ICMP est une copie paquet→paquet de régions
 * sans recouvrement. Aucun bpf_xdp_adjust_head : avec un delta variable, le
 * verifier ne sait pas re-borner le pointeur data après l'helper. Pas de
 * buffer sur la pile : la pile combinée lfw_xdp + reject_send doit rester
 * ≤ 512 o (limite verifier). */
/* noinline : cadre propre (limite verifier : pile combinée de la chaîne
 * d'appels ≤ 512 o, le callback bpf_loop s'empile sur l'appelant). */
__attribute__((noinline)) static int reject_send(struct xdp_md *ctx, const struct pkt *p, __u8 kind) {
    /* S3 (défense en profondeur) : sur une trame 802.1Q/QinQ, la lecture
     * « oe + 14 = en-tête IP » tombe sur les octets TCI des étiquettes — la
     * réponse forgée partirait avec des champs dérivés d'octets contrôlés
     * par l'émetteur. décide() traduit déjà le verdict en drop pour ces
     * trames ; cette garde couvre tout futur site d'appel (fail-closed,
     * deux instructions, rien d'alloué). */
    if (p->vlan_tags)
        return XDP_DROP;
    const int is_tcp = p->proto == IPPROTO_TCP;
    const int want_rst = kind == 1 || (kind == 0 && is_tcp);
    const int v4 = p->family == 4;
    const __u32 hdr = v4 ? 20 : 40;                          /* en-tête IP */
    const __u32 l4 = want_rst ? 20 : (v4 ? 36 : 56);         /* TCP | ICMP + IP citée (20/40) + 8 o */
    const __u32 need = 14 + hdr + l4;                        /* taille de la réponse */
    __u8 *data = (__u8 *)(long)ctx->data;
    void *end = (void *)(long)ctx->data_end;

    /* --- lectures du paquet original, bornes par pointeur (comme parse()) --- */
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
    /* adresses : réponse src = dst original, dst = src original */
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
    if (want_rst) {
        odport = *(__u16 *)(otcp + 0);
        osport = *(__u16 *)(otcp + 2);
        oseq = bpf_ntohl(*(volatile __u32 *)(otcp + 4));
        oack = bpf_ntohl(*(volatile __u32 *)(otcp + 8));
        ofl = *(volatile __u8 *)(otcp + 13);
    }

    /* --- place pour la réponse : réécriture en place, sinon fail-closed --- */
    if ((void *)(data + need) > end)
        return XDP_DROP;
    __u8 *nh = data + 14;   /* nouvel en-tête IP */
    __u8 *l4p = nh + hdr;   /* L4 de la réponse */
    if ((void *)(l4p + l4) > end)
        return XDP_DROP;

    /* --- écriture de la réponse, directement dans le paquet --- */
    *(volatile __u32 *)(data + 0)  = (m1 >> 16) | (m2 << 16); /* dest = orig src */
    *(volatile __u16 *)(data + 4)  = (__u16)(m2 >> 16);
    *(volatile __u16 *)(data + 6)  = (__u16)m0;                /* src = orig dest */
    *(volatile __u16 *)(data + 8)  = (__u16)(m0 >> 16);
    *(volatile __u16 *)(data + 10) = (__u16)m1;
    *(__u16 *)(data + 12) = v4 ? bpf_htons(ETH_P_IP) : bpf_htons(ETH_P_IPV6);

    const __u8 icmp_code = kind == 3 ? 1 : 3; /* admin-prohibited : 1 ; port-unreachable : 3 */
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
        ip->check = csum_fold(csum_add(0, ip, sizeof *ip));

        if (want_rst) {
            struct tcphdr *tcp = (void *)l4p;
            __builtin_memset(tcp, 0, 20); /* flags de l'original à zéro */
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
            /* checksum TCP : pseudo-en-tête + segment */
            __u32 c = csum_add(0, &ip->saddr, 8);
            c += IPPROTO_TCP;
            c += l4;
            tcp->check = 0;
            c = csum_add(c, tcp, l4);
            tcp->check = csum_fold(c);
        } else {
            /* ICMP dest-unreachable citant l'IP originale (20 o) + 8 o de L4 :
             * copie paquet→paquet, régions sans recouvrement. */
            __u8 *ic = l4p;
            *(volatile __u32 *)(ic + 4) = 0;
            ic[0] = 3;
            ic[1] = icmp_code;
            *(__u16 *)(ic + 2) = 0;
            __builtin_memcpy(ic + 8, oh, 20);
            __builtin_memcpy(ic + 28, otcp, 8);
            const __u32 c = csum_add(0, ic, l4);
            *(__u16 *)(ic + 2) = csum_fold(c);
        }
    } else {
        /* IPv6 : en-tête 40 o, ICMPv6 (type 1) ou TCP RST. */
        *(volatile __u32 *)nh = 0x60000000; /* version 6, tc/flow nuls */
        *(__u16 *)(nh + 4) = bpf_htons(l4);
        nh[6] = want_rst ? IPPROTO_TCP : IPPROTO_ICMPV6;
        nh[7] = 64;
#pragma unroll
        for (__u32 i = 0; i < 4; i++) {
            *(volatile __u32 *)(nh + 8 + 4 * i) = asrc[i];  /* saddr = dst orig */
            *(volatile __u32 *)(nh + 24 + 4 * i) = adst[i]; /* daddr = src orig */
        }
        if (want_rst) {
            struct tcphdr *tcp = (void *)l4p;
            __builtin_memset(tcp, 0, 20); /* flags de l'original à zéro */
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
            tcp->check = csum_fold(c);
        } else {
            __u8 *ic = l4p;
            *(volatile __u32 *)(ic + 4) = 0;
            ic[0] = 1; /* destination unreachable */
            ic[1] = kind == 3 ? 1 : 4; /* admin-prohibited : 1 ; port-unreachable : 4 */
            *(__u16 *)(ic + 2) = 0;
            __builtin_memcpy(ic + 8, oh, 40);
            __builtin_memcpy(ic + 48, otcp, 8);
            __u32 c = csum_add(0, nh + 8, 32);
            c += l4;
            c += IPPROTO_ICMPV6;
            c = csum_add(c, ic, l4);
            *(__u16 *)(ic + 2) = csum_fold(c);
        }
    }
    return bpf_redirect(ctx->ingress_ifindex, 0);
}

/* Sémantique 3.7 pour un hook ; `tc` : 0 = ingress (XDP), 1 = egress (TC).
 * noinline : un cadre propre sort le scan/fk/cand de lfw_xdp — la pile
 * combinée d'une chaîne d'appels verifier est plafonnée à 512 o et les
 * callbacks bpf_loop (scan_one, route_one : 64 o) s'empilent sur le cadre
 * de l'appelant. */
__attribute__((noinline)) static enum decision decide(void *ctx, const int tc, const struct pkt *p, __u32 ifindex,
                                                       __u8 *rej_kind) {    __u32 zero = 0;
    __u32 *active = bpf_map_lookup_elem(&lfw_active, &zero);
    __u32 gen = active ? *active : 0;
    /* Époque monotone : seule valeur stampée/comparée pour le cache de verdicts. */
    __u32 *ep = bpf_map_lookup_elem(&lfw_epoch, &zero);
    __u32 epoch = ep ? *ep : 0;
    /* Un paquet est évalué entièrement par la génération lue ici (5.1). */
    void *chains = bpf_map_lookup_elem(&lfw_chains, &gen);
    if (!chains)
        return DECIDE_ACCEPT; /* aucune génération chargée : programme pas encore armé */

    struct lfw_chain_key key = {.ifindex = ifindex, .hook = tc ? LFW_EGRESS : LFW_INGRESS};
    struct lfw_chain *chain = bpf_map_lookup_elem(chains, &key);
    if (!chain) {
        key.ifindex = 0;
        chain = bpf_map_lookup_elem(chains, &key);
    }
    /* `default drop|allow` du DSL (M3) : pseudo-chaîne sentinelle par hook
     * (aucune entrée, policy seule). Absente : hooks par défaut v1. */
    if (!chain) {
        key.ifindex = LFW_DEFAULT_IFINDEX;
        chain = bpf_map_lookup_elem(chains, &key);
    }
    if (!chain) /* défauts fixes des hooks (pas de `default` dans la config) */
        return tc ? DECIDE_ACCEPT : DECIDE_DROP;

    struct scan s = {.p = p, .first = chain->first_entry, .n = chain->n_entries, .gen = gen, .verdict = -1, .rej_kind = chain->policy_reject_kind};
    /* n_entries vient d'une map : le verifier exige une borne constante. */
    if (s.n > LFW_MAX_ENTRIES)
        s.n = LFW_MAX_ENTRIES;
    bpf_loop(s.n, scan_one, &s, 0);

    /* S3 (audit) : sur une trame 802.1Q/QinQ, reject_send suppose que
     * oe+14 est l'en-tête IP — ce sont en réalité les octets TCI des
     * étiquettes : la réponse forgée partirait avec des champs (IP, ports,
     * seq) dérivés d'octets contrôlés par l'émetteur. Décision verrouillée :
     * « reject sur trame étiquetée = drop » (fail-closed) — pas d'épluchage
     * de tags (bpf_xdp_adjust_head à delta variable, refusé par le verifier,
     * cf. CONTINUE.md « Lessons learned »). La règle compte et journalise
     * ici le drop réellement appliqué ; le chemin non tagué est inchangé
     * (un seul octet testé, court-circuit). */
    if (p->vlan_tags && s.verdict == LFW_REJECT)
        s.verdict = LFW_DROP;

    if (s.verdict >= 0) {
        count(s.rule_id, p->len);
        if (s.flags & LFW_E_LOG)
            emit(ctx, tc, ifindex, p, 0, s.verdict, s.rule_id, epoch);
        if (rej_kind)
            *rej_kind = s.rej_kind;
        return accept_if(s.verdict);
    }

    if (s.candidate) {
        count(s.candidate, p->len);
        /* Clé du cache : flow « telle que vue » + site d'attachement
         * (ifindex, hook) — S1 : un verdict appris sur une interface (ou un
         * hook) ne doit jamais servir sur un autre (CWE-282/863), que la
         * politique y soit plus stricte ou non. Même lookup, même map. */
        struct lfw_verdict_key fk = {.flow = {.family = p->family, .proto = p->proto, .sport = p->sport, .dport = p->dport}};
        __builtin_memcpy(fk.flow.src, p->src, 16);
        __builtin_memcpy(fk.flow.dst, p->dst, 16);
        fk.ifindex = ifindex;
        fk.hook = tc ? LFW_EGRESS : LFW_INGRESS;
        struct lfw_cached_verdict *cv = bpf_map_lookup_elem(&lfw_verdicts, &fk);
        if (cv && cv->generation == epoch && cv->expires_ns > bpf_ktime_get_ns()) {
            /* 7.3 : verdict servi par le cache — compté à part des règles et
             * des policies (id de la plage LFW_STAT_ID_BASE). */
            count(LFW_STAT_CACHE_HIT, p->len);
            /* S3 : verdict reject déjà en cache sur trame étiquetée = drop
             * (même décision que la voie règle/policy, voir plus haut). */
            if (p->vlan_tags && cv->verdict == LFW_REJECT)
                return DECIDE_DROP;
            return accept_if(cv->verdict);
        }
        emit(ctx, tc, ifindex, p, 1, LFW_INSPECT, s.candidate, epoch);
        return (s.cand_flags & LFW_E_ONMISS_ALLOW) ? DECIDE_PROVISIONAL : DECIDE_DROP;
    }

    /* S3 : même règle pour la policy — un reject de policy sur trame
     * étiquetée devient un drop (compteur/événement cohérents, cf. plus haut). */
    const __u8 policy_verdict =
        p->vlan_tags && chain->policy_verdict == LFW_REJECT ? LFW_DROP : chain->policy_verdict;
    count(chain->policy_id, p->len);
    if (policy_verdict == LFW_INSPECT) {
        if (!(chain->policy_flags & LFW_E_LIMIT) || take_token(chain->policy_limit, gen))
            emit(ctx, tc, ifindex, p, 1, LFW_INSPECT, 0, epoch);
        return (chain->policy_flags & LFW_E_ONMISS_ALLOW) ? DECIDE_PROVISIONAL : DECIDE_DROP;
    }
    if (chain->policy_flags & LFW_E_LOG)
        emit(ctx, tc, ifindex, p, 0, policy_verdict, 0, epoch);
    if (rej_kind)
        *rej_kind = s.rej_kind;
    return accept_if(policy_verdict);
}

/* Voie egress d'un paquet accepté ET routé — depuis la pile XDP :
 * NAT (10.2, sinon contourné par la redirection), flow sous le tuple fil
 * (jamais sous le tuple d'origine — seconde voie hors NAT, audit PART 6 item
 * 12), puis forward_marked. `d`/`dnat` déportés dans la cellule (les appels
 * BPF n'ont que 5 registres d'arguments ; tout le reste passe par la pile du
 * hook — le cadre ne peut pas gonfler, cf. scratch par CPU). La réponse
 * dé-NATée (dnat) ou la route vers l'externe... noinline : l'ensemble des
 * scratchs (nat_orig, clés de flows) reste hors du cadre de lfw_xdp — la
 * chaîne lfw_xdp + decide + callback dois rester sous 512 combinés. */
__attribute__((noinline)) static int xnat_forward(struct xdp_md *ctx, const struct pkt *p, __u32 gen,
                                                  struct lfw_mark *m) {
    /* La cellule porte l'identité DU PAQUET : le hook l'a remplie depuis sa
     * lecture (now + verdict) ; le callback n'a plus rien à déduire. */
    const __u64 now = m->now;
    const __u8 d = m->d, dnat = m->dnat;

    /* NAT de la réponse dé-NATée : jamais re-traduite (elle repart vers le
     * distant TELLE QUELLE, tuple d'origine — re-SNATer un dé-NATé produirait
     * un double mapping pour la même connexion). */
    if (!dnat) {
        struct nat_orig orig = {};
        const int nat = nat_snat_xdp(ctx, p, m->rm.out_ifindex, &orig);
        if (nat < 0)
            return XDP_DROP; /* NAT exigé, impossible : fail-closed (10.2) */
        if (d == DECIDE_ACCEPT) {
            /* flow sous le tuple fil : p est réécrit (clé = tuple émis) —
             * créer sous le tuple d'origine ouvrirait une seconde voie vers
             * l'hôte interne, hors NAT et hors péremption. */
            struct lfw_flow *f = ct_accept(p, now);
            if (nat > 0 && f) {
                f->nat = 1;
                __builtin_memcpy(f->nat_src, orig.src, 16);
                f->nat_sport = orig.sport;
            }
        }
    } else if (d == DECIDE_ACCEPT) {
        nat_flow_refresh(m, p, now);
    }
    return forward_marked(ctx, p, m->rm.out_ifindex, m->rm.route_id, m->rm.gw_family, m->rm.gw);
}

SEC("xdp")
int lfw_xdp(struct xdp_md *ctx) {
    struct pkt p = {};
    if (parse((void *)(long)ctx->data, (void *)(long)ctx->data_end, &p) < 0)
        return XDP_DROP;
    /* Pare-feu IP : ARP et autres trames non IP passent (sinon `policy drop`
     * casserait la résolution de voisins). */
    if (!p.family)
        return XDP_PASS;
    const __u64 now = bpf_ktime_get_ns();
    ct_classify(&p, now);
    __u32 zero = 0;
    __u32 *active = bpf_map_lookup_elem(&lfw_active, &zero);
    const __u32 gen = active ? *active : 0;
    /* Dé-NAT (10.2) AVANT routage et chaîne : la réponse est ensuite décrite
     * par son tuple d'origine (hôte interne), tandis que la flow reste
     * enregistrée sous le tuple fil. Flow absente (mapping expiré ou évacué)
     * = rien n'est récrit, audit PART 6 item 12 : jamais de résurrection —
     * la chaîne vote normalement (fail-closed sur `policy drop`). */
    struct lfw_mark *m = bpf_map_lookup_elem(&lfw_mark, &zero);
    if (!m)
        return XDP_PASS; /* sans grattoir (jamais en pratique) : pas de routage ni de dé-NAT, le pare-feu vote quand même */
    /* La cellule par CPU survit au paquet précédent : la marque de routage est
     * remise à zéro — route_one n'écrit que sur une correspondance, une
     * valeur périmée redirigerait un paquet sans route (audit PART 6, état
     * partagé entre paquets). */
    __builtin_memset(&m->rm, 0, sizeof m->rm);
    const __u8 dnat =
        (__u8)nat_dnat((void *)(long)ctx->data, (void *)(long)ctx->data_end, &p, now, m);
    /* Routage avant pare-feu (3.11, 3.7.1) : la première route matchante
     * marque le paquet ; l'évaluation des chaînes continue normalement. */
    route_lookup(&p, ctx->ingress_ifindex, gen, &m->rm);
    __u8 rej_kind = 0;
    const enum decision d = decide(ctx, 0, &p, ctx->ingress_ifindex, &rej_kind);
    if (d == DECIDE_DROP)
        return XDP_DROP; /* un drop ne redirige jamais (3.11) */
    if (d == DECIDE_REJECT) {
        /* Réponse NATée : rejeter forgerait une réponse signée du tuple
         * interne sans traduction — fuite de l'adresse interne sur la patte
         * externe. Fail-closed (10.2) : drop, pas de réponse forgée. */
        if (dnat)
            return XDP_DROP;
        return reject_send(ctx, &p, rej_kind); /* réponse forgée à l'émetteur (10.1) */
    }
    /* Acceptation (définitive ou provisoire on-miss allow) : applique la
     * marque — une flow routée ne doit pas voir son premier paquet partir
     * par le routage noyau et les suivants par la redirection. */
    if (m->rm.out_ifindex) {
        /* Stade pour xnat_forward : ≤ 5 registres d'arguments BPF. */
        m->now = now;
        m->d = (__u8)d;
        m->dnat = dnat;
        return xnat_forward(ctx, &p, gen, m);
    }
    if (d == DECIDE_ACCEPT) {
        /* NATée : rafraîchit la flow sous le tuple fil — créer sous le tuple
         * d'origine ouvrirait une seconde voie vers l'hôte interne, hors NAT. */
        if (dnat)
            nat_flow_refresh(m, &p, now);
        else
            ct_accept(&p, now);
    }
    return XDP_PASS;
}

/* Hook egress (TC) : applique les chaînes `egress` (défaut allow) et alimente
 * la table de flows avec les connexions sortantes — leurs réponses entrantes
 * sont alors `established` (6.2). */
SEC("tc")
int lfw_tc_egress(struct __sk_buff *skb) {
    /* En-têtes dans la partie linéaire (au moins ce que parse() lit). */
    bpf_skb_pull_data(skb, skb->len < 256 ? skb->len : 256);
    struct pkt p = {};
    /* Trafic sortant illisible : passe (défaut egress = allow ; le trafic
     * local n'est pas une frontière de confiance en v1). */
    if (parse((void *)(long)skb->data, (void *)(long)skb->data_end, &p) < 0 || !p.family)
        return TC_ACT_OK;
    const __u64 now = bpf_ktime_get_ns();
    ct_classify(&p, now);
    const enum decision d = decide(skb, 1, &p, skb->ifindex, 0);
    if (d == DECIDE_ACCEPT) {
        /* NAT (10.2) : verdict ACCEPT, puis réécriture de la source, puis
         * flow. La clé de la table de flows est le tuple « tel qu'il part sur
         * le fil » : ct_accept est donc appelé APRÈS la réécriture, et le
         * tuple d'origine (nat_orig) est enregistré dans cette même entrée.
         * Un seul état, un seul stockage : l'entrée NAT meurt avec la flow
         * (audit PART 6 item 12 — jamais de résurrection d'un mapping). */
        struct nat_orig orig = {};
        const int nat = nat_snat(skb, &p, skb->ifindex, &orig);
        if (nat < 0)
            return TC_ACT_SHOT; /* NAT exigé, impossible : fail-closed */
        struct lfw_flow *f = ct_accept(&p, now);
        if (nat > 0 && f) {
            f->nat = 1;
            __builtin_memcpy(f->nat_src, orig.src, 16);
            f->nat_sport = orig.sport;
        }
    }
    /* egress : reject retombe en shot (la réponse est forgée côté ingress). */
    return d == DECIDE_DROP || d == DECIDE_REJECT ? TC_ACT_SHOT : TC_ACT_OK;
}
