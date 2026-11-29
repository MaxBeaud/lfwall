/*
 * ABI des maps BPF partagée entre le compilateur (C++) et le programme XDP (C).
 * Fait foi pour le layout champ par champ ; la structure est décrite en
 * section 5 de la spec. Toute modification incompatible incrémente
 * LFW_ABI_VERSION (les maps épinglées sont rangées par version).
 *
 *  - Générations (5.1, D19) : chaque famille compilée est une
 *    ARRAY_OF_MAPS à LFW_GEN_SLOTS slots ; `lfw_active` (ARRAY[1]) désigne
 *    le slot actif. Un reload crée des maps internes neuves, dimensionnées au
 *    contenu, les insère dans le slot inactif puis écrit `lfw_active`.
 *  - Époque (v5) : `lfw_epoch` (ARRAY[1], u32) est un compteur monotone,
 *    distinct du slot. Le démon l'incrémente avant d'écrire `lfw_active` à
 *    chaque reload ou rollback. Le champ `generation` des événements et du
 *    cache de verdicts porte cette époque (jamais l'indice de slot, qui
 *    alterne 0/1 et ferait revalider un verdict périmé après reload→reload).
 *  - Les maps internes de type ARRAY portent BPF_F_INNER_MAP : leur taille
 *    peut différer du gabarit. HASH et LPM sont libres de taille.
 *  - Une règle = N entrées (une par conjonction de sa DNF), contiguës.
 *  - Sets CIDR : un LPM trie par génération, clé préfixée par l'id du set ;
 *    sets de ports : hash {set_id, port}.
 *  - Hors génération (5.2) : sets dynamiques, cache de verdicts (invalidé
 *    par le numéro de génération), buckets, stats, événements.
 */
#ifndef LFWALL_XDP_ABI_H
#define LFWALL_XDP_ABI_H

#ifdef __cplusplus
#include <cstdint>
typedef std::uint8_t lfw_u8;
typedef std::uint16_t lfw_u16;
typedef std::uint32_t lfw_u32;
typedef std::uint64_t lfw_u64;
#else
#include <linux/types.h>
typedef __u8 lfw_u8;
typedef __u16 lfw_u16;
typedef __u32 lfw_u32;
typedef __u64 lfw_u64;
#endif

/* v8 (S1) : la clé du cache de verdicts `lfw_verdicts` étend le 5-tuple
 * d'ifindex + hook — clés et valeurs des autres maps inchangées. Cette map
 * est épinglée hors génération : un ancien binaire v7 chargé sur un pin dir
 * v8 échouerait sur la longueur de clé (changement incompatible → bump).
 *
 * v9 (M9, NAT 10.2) : `lfw_chain` gagne nat_kind/nat_ip (adresse NAT de la
 * chaîne) et `lfw_flow` gagne l'entrée NAT (nat, nat_src, nat_sport) — la
 * table de flows est la SEULE source de l'état NAT (audit PART 6 item 12) :
 * pas de map dédiée, donc aucun mapping ne peut ressusciter après éviction.
 *
 * v10 (M7.2, SPEC 10.4) : configurable conntrack timeouts — `lfw_chain` gains
 * `policy_timeout_s`, `lfw_entry` gains `timeout_s`, `lfw_flow` uses its 4-byte
 * pad slot for per-flow `timeout_s`, and per-generation `lfw_ct_timeouts` holds
 * global protocol/state timeouts.
 *
 * v11 (M7.5, SPEC 10.5) : canary deploy — pinned `lfw_active_if` hash map
 * (ifindex -> generation) consulted before `lfw_active[0]` so a canary
 * generation can be isolated to selected interfaces before `promote`/`abort`. */

#define LFW_ABI_VERSION 11

#define LFW_GEN_SLOTS 2

#define LFW_MAX_CHAINS 256
/* Borne par chaîne (SPEC 3.8), appliquée par le semi (sema/resolver.hpp :
 * max_rules_per_chain, static_assert ci-dessous côté C++). Le parcours du
 * noyau n'a pas de borne propre : bpf_loop est borné par n_entries de la
 * chaîne, lui-même plafonné par LFW_MAX_ENTRIES (lfwall.bpf.c, decide()). */
#define LFW_MAX_RULES 4096
#define LFW_MAX_ENTRIES 65536     /* entrées DNF, toutes chaînes */
#define LFW_MAX_CIDR_ELEMS 262144
#define LFW_MAX_PORT_WORDS 262144  /* mots de bitmap de ports (≤ 1024 par set) */
#define LFW_MAX_ROUTES 1024
#define LFW_SLICE_MAX 256         /* slice remonté pour inspect (3.6) */
#define LFW_POLICY_ID_BASE 1000000 /* ids de compteur des policies */
/* Stats hors règles/policies (7.3) : hits de cache, remontées (événements
 * inspect) et redirections par route. Troisième plage d'ids, sans collision
 * avec les rule_id (< LFW_POLICY_ID_BASE) ni les policy_id
 * (LFW_POLICY_ID_BASE + index de chaîne < LFW_MAX_CHAINS). Ce sont des clés
 * de `lfw_stats` (per-CPU hash, clé u32) : le layout de la map ne change pas,
 * donc aucun bump d'ABI. */
#define LFW_STAT_ID_BASE 2000000
#define LFW_STAT_CACHE_HIT LFW_STAT_ID_BASE /* verdict servi par le cache */
#define LFW_STAT_UPLOAD (LFW_STAT_ID_BASE + 1) /* remontée : événement inspect poussé */
/* Redirections par route (3.11) : une clé par route_id, qui vaut 1..N avec
 * N ≤ LFW_MAX_ROUTES (chaque route produit au moins une entrée de la map
 * `lfw_routes`, elle-même bornée par LFW_MAX_ROUTES). */
#define LFW_STAT_REDIRECT_BASE (LFW_STAT_ID_BASE + 256)
/* Buckets (hors génération) : rule_id, puis un slot par policy de chaîne. */
#define LFW_MAX_BUCKETS (LFW_MAX_ENTRIES + LFW_MAX_CHAINS)

/* Drapeaux des maps internes : doivent être identiques au gabarit. */
#define LFW_INNER_ARRAY_FLAGS 4096 /* BPF_F_INNER_MAP */
#define LFW_INNER_LPM_FLAGS 1      /* BPF_F_NO_PREALLOC */

enum lfw_verdict {
    LFW_ALLOW = 0,
    LFW_DROP = 1,
    LFW_INSPECT = 2,
    LFW_REJECT = 3,
    LFW_PENDING = 4, /* P3: in-flight slow-path inspection tombstone in lfw_verdicts */
};
/* P3: max lifetime of an in-flight inspect tombstone (2x 250ms worker timeout,
 * well under the 1s TCP SYN retransmit so a crashed slow path still retries). */
#define LFW_INSPECT_PENDING_NS (500ULL * 1000000ULL)
enum lfw_hook { LFW_INGRESS = 0, LFW_EGRESS = 1 };
/* NAT IPv4 (10.2) : SNAT seulement (DNAT = v2). */
enum lfw_nat_kind { LFW_NAT_NONE = 0, LFW_NAT_MASQUERADE = 1, LFW_NAT_SNAT = 2 };

/* Champs présents dans une entrée (match_mask) ; même bit dans neg_mask = négation. */
enum lfw_field {
    LFW_F_PROTO = 1u << 0,
    LFW_F_SRC = 1u << 1,
    LFW_F_DST = 1u << 2,
    LFW_F_SPORT = 1u << 3,
    LFW_F_DPORT = 1u << 4,
    LFW_F_STATE = 1u << 5,
    LFW_F_LEN = 1u << 6,
    LFW_F_CONNS = 1u << 7,
    LFW_F_TCPFLAGS = 1u << 8,
    LFW_F_ICMP = 1u << 9,
    LFW_F_FRAG = 1u << 10,
    LFW_F_VLAN = 1u << 11,   /* tag 802.1Q externe (vlan_ids[0]) — v7 */
    LFW_F_CVLAN = 1u << 12,  /* C-tag QinQ interne (vlan_ids[1]) — v7 */
};

enum lfw_entry_flags {
    LFW_E_LOG = 1u << 0,
    LFW_E_LIMIT = 1u << 1,
    LFW_E_ONMISS_ALLOW = 1u << 2,
    LFW_E_DYN_SRC = 1u << 3,   /* src_set désigne un set dynamique */
    LFW_E_DYN_DST = 1u << 4,
    LFW_E_DYN_SPORT = 1u << 5,
    LFW_E_DYN_DPORT = 1u << 6,
};

/* Clé de chaîne : ifindex 0 = toutes les interfaces du hook ; 0xFFFFFFFF =
 * pseudo-chaîne des `default` du DSL (M3) : policy du hook quand aucune
 * chaîne ne couvre l'(ifindex, hook). Aucunes entrées (n_entries = 0). */
struct lfw_chain_key {
    lfw_u32 ifindex;
    lfw_u32 hook;
};

#define LFW_DEFAULT_IFINDEX 0xFFFFFFFFu

struct lfw_chain {
    lfw_u32 first_entry;
    lfw_u32 n_entries;
    lfw_u32 policy_id;       /* id de compteur de la policy (stats) */
    lfw_u32 policy_limit;    /* index dans lfw_limits / lfw_buckets de la policy */
    lfw_u8 policy_verdict;
    lfw_u8 policy_flags;     /* lfw_entry_flags (LOG, LIMIT, ONMISS_ALLOW) */
    lfw_u8 policy_reject_kind; /* reject : 0 auto, 1 tcp-reset, 2 icmp-unreach, 3 icmp-admin (v7) */
    lfw_u8 nat_kind;         /* NAT IPv4 (10.2) : 0 aucun, 1 masquerade, 2 snat */
    lfw_u8 nat_ip[16];       /* adresse NAT (IPv4 dans les 4 premiers octets) */
    lfw_u32 policy_timeout_s; /* v10 (10.4): per-policy flow timeout override (0 = global) */
};

/* Une conjonction de la DNF d'une règle. Les ports d'une plage unique sont
 * inline (set == 0) ; sinon le set est consulté. */
struct lfw_entry {
    lfw_u32 rule_id;
    lfw_u8 verdict;
    lfw_u8 proto;
    lfw_u16 match_mask;
    lfw_u16 neg_mask;
    lfw_u16 flags;
    lfw_u32 src_set;
    lfw_u32 dst_set;
    lfw_u32 sport_set;
    lfw_u32 dport_set;
    lfw_u16 sport_lo, sport_hi;
    lfw_u16 dport_lo, dport_hi;
    lfw_u16 len_lo, len_hi;
    lfw_u32 state_mask;
    lfw_u32 conns_count;
    lfw_u32 conns_window_s;
    lfw_u32 ttl_s;           /* inspect : TTL du verdict mis en cache */
    /* Matchers L4 de détail (revue) : flags TCP (valeur = masque), type/code
     * ICMP (code 0xFF = tous), fragment non initial (LFW_F_FRAG sans champ :
     * le bit match_mask + neg_mask suffisent). */
    lfw_u8 tcp_mask, tcp_value;
    lfw_u8 icmp_type;
    lfw_u8 icmp_code;
    lfw_u8 reject_kind;      /* verdict reject : 0 auto, 1 tcp-reset, 2/3 icmp (v7) */
    lfw_u8 _pad2;
    /* VLAN (v7) : id 0 = non taggé. Plage lo..hi, ou set (bitmap de ports
     * réutilisé : les ids VLAN tiennent sur 12 bits). */
    lfw_u16 vlan_lo, vlan_hi;
    lfw_u16 cvlan_lo, cvlan_hi;
    lfw_u32 vlan_set;
    lfw_u32 cvlan_set;
    lfw_u32 timeout_s;       /* v10 (10.4): per-rule flow timeout override (0 = global) */
};

/* `limit N/fenêtre` par règle (indexé par rule_id), en GCRA : un paquet est
 * admis si TAT − now ≤ tolerance_ns, puis TAT = max(TAT, now) + interval_ns.
 * Arithmétique entière exacte (1/h comme 1M/s), rafale = N. L'état (TAT) vit
 * dans `lfw_buckets`, partagé entre CPU (mise à jour par compare-and-swap). */
struct lfw_limit {
    lfw_u64 interval_ns;     /* fenêtre / N ; 0 = pas de limite */
    lfw_u64 tolerance_ns;    /* fenêtre − interval : rafale de N paquets */
};

/* Clé LPM : prefixlen couvre set_id (32) + family (8) + préfixe d'adresse. */
struct lfw_lpm_key {
    lfw_u32 prefixlen;
    lfw_u32 set_id;          /* big-endian pour l'ordre des bits LPM */
    lfw_u8 family;           /* 4 ou 6 */
    lfw_u8 addr[16];
} __attribute__((packed));

#define LFW_LPM_FIXED_BITS (32 + 8)

/* Sets dynamiques de ports : un élément par port (expiration individuelle). */
struct lfw_port_key {
    lfw_u32 set_id;
    lfw_u16 port;
    lfw_u16 _pad;
};

/* Sets statiques de ports : bitmap de 65 536 bits par set, en mots de 64 bits
 * ; seuls les mots non nuls sont stockés (≤ 1024 par set, quelle que soit la
 * taille des plages). Valeur : lfw_u64, bit (port & 63) du mot (port >> 6). */
struct lfw_portmap_key {
    lfw_u32 set_id;
    lfw_u32 word;
};

/* Route (3.11) : une entrée par conjonction, évaluée avant les chaînes. */
struct lfw_route {
    struct lfw_entry match;  /* verdict ignoré */
    lfw_u32 in_ifindex;      /* 0 = toutes */
    lfw_u32 out_ifindex;
    lfw_u8 gw_family;        /* 0 = résolution FIB */
    lfw_u8 gw[16];
    lfw_u8 gw_mac[6];
};

/* P1: LPM fast-path key for pure destination-CIDR routesets.
 * prefixlen = LFW_ROUTE_LPM_FIXED_BITS (8) + CIDR prefix (0..32 or 0..128).
 * Value in lfw_route_lpm[gen] is the index into lfw_routes[gen]. */
struct lfw_route_lpm_key {
    lfw_u32 prefixlen;
    lfw_u8 family; /* 4 or 6 */
    lfw_u8 addr[16];
} __attribute__((packed));

#define LFW_ROUTE_LPM_FIXED_BITS 8

/* P1: per-generation route dispatch metadata (lfw_route_meta[gen]). */
struct lfw_route_meta {
    lfw_u32 count;    /* exact route count in lfw_routes[gen] (0 = skip routing) */
    lfw_u8 lpm_only;  /* 1 = use O(1) lfw_route_lpm lookup (preserves first-match) */
    lfw_u8 cacheable; /* 1 = non-LPM routeset safe for O(1) lfw_route_cache LRU */
    lfw_u8 _pad[2];
};

/* P1: LRU cache for policy routes (keyed by ingress iface, 5-tuple, VLAN tags;
 * invalidated atomically on reload/rollback via monotonic `epoch`). */
#define LFW_MAX_ROUTE_CACHE 65536

struct lfw_route_cache_key {
    lfw_u32 in_ifindex;
    lfw_u8 family;
    lfw_u8 proto;
    lfw_u16 sport;
    lfw_u16 dport;
    lfw_u16 vlan0;
    lfw_u16 vlan1;
    lfw_u16 _pad;
    lfw_u8 src[16];
    lfw_u8 dst[16];
};

struct lfw_route_cache_val {
    lfw_u32 epoch;
    lfw_u32 out_ifindex; /* 0 = negative cache (no route matched) */
    lfw_u32 route_id;
    lfw_u8 gw_family;
    lfw_u8 gw[16];
    lfw_u8 gw_mac[6];
    lfw_u8 _pad;
};

/* Événement ring buffer (7.3) : enregistrement binaire à taille fixe. */
struct lfw_event {
    lfw_u64 ts_ns;
    lfw_u32 rule_id;         /* 0 = policy de la chaîne */
    lfw_u32 ifindex;
    lfw_u32 generation;      /* époque monotone (lfw_epoch), pas le slot */
    lfw_u8 type;             /* 0 = log, 1 = inspect */
    lfw_u8 verdict;
    lfw_u8 hook;
    lfw_u8 proto;
    lfw_u8 family;
    lfw_u8 _pad[3];
    lfw_u8 src[16];
    lfw_u8 dst[16];
    lfw_u16 sport, dport;
    lfw_u16 len;
    lfw_u16 slice_len;       /* inspect uniquement */
    lfw_u8 slice[LFW_SLICE_MAX];
};

/* 5-tuple. Table de flows (6.2) : canonique — extrémités ordonnées
 * (adresse, port), pour qu'aller et retour d'une même flow partagent
 * l'entrée SANS site d'attachement (un flux routé traverse deux
 * interfaces : le scoper casserait `established`, cf. lfw_verdict_key).
 * ICMP echo : sport = dport = id. */
struct lfw_flow_key {
    lfw_u8 family;
    lfw_u8 proto;
    lfw_u16 sport, dport;
    lfw_u16 _pad;
    lfw_u8 src[16];
    lfw_u8 dst[16];
};

/* Clé du cache de verdicts inspect (3.6, S1) : flow « telle que vue »
 * PLUS le site d'attachement (ifindex, hook — encodage lfw_hook, celui
 * de lfw_event.hook). Un verdict appris sur une interface ou un hook
 * vaut pour ce couple seulement (CWE-282/863) : la même 5-tuple vue sur
 * une autre interface ne doit jamais hériter du verdict. */
struct lfw_verdict_key {
    struct lfw_flow_key flow;
    lfw_u32 ifindex;
    lfw_u8 hook;
    lfw_u8 _pad[3];
};

struct lfw_cached_verdict {
    lfw_u64 expires_ns;
    lfw_u32 generation;      /* époque (lfw_epoch) : invalide le cache au reload/rollback */
    lfw_u8 verdict;
    lfw_u8 _pad[3];
};

/* --- Table de flows (6.2, D1-a) ------------------------------------------------ */

/* États de flow : mêmes bits que le masque `state` des entrées. */
enum lfw_ct_state {
    LFW_CT_NEW = 1u << 0,
    LFW_CT_ESTABLISHED = 1u << 1,
    LFW_CT_RELATED = 1u << 2,
    LFW_CT_INVALID = 1u << 3,
};

#define LFW_MAX_FLOWS 262144
#define LFW_MAX_CONNS_KEYS 65536

/* Expiration (6.2) : TCP établi 2 h, TCP en fermeture 30 s, autres 60 s. */
#define LFW_CT_TCP_ESTABLISHED_NS (2ULL * 3600 * 1000000000ULL)
#define LFW_CT_CLOSING_NS (30ULL * 1000000000ULL)
#define LFW_CT_OTHER_NS (60ULL * 1000000000ULL)

/* Global conntrack timeouts per generation (v10, SPEC 10.4). 0 = built-in default. */
struct lfw_ct_timeouts {
    lfw_u64 tcp_new_ns;
    lfw_u64 tcp_established_ns;
    lfw_u64 tcp_closing_ns;
    lfw_u64 udp_ns;
    lfw_u64 icmp_ns;
    lfw_u64 other_ns;
};

/* Valeur de la table de flows (clé : lfw_flow_key canonique). Créée ou
 * rafraîchie uniquement sur un verdict d'acceptation définitif — jamais par
 * un drop ni par un `on-miss allow` provisoire.
 *
 * Entrée NAT (v9, 10.2) : la SNAT de la chaîne egress enregistre ici le tuple
 * d'ORIGINE (nat_src/nat_sport) dans l'entrée créée sous le tuple NATÉ — une
 * seule map, donc l'entrée NAT meurt avec la flow : expirée ou évacuée, elle
 * n'est jamais ressuscitée (audit PART 6 item 12), et la reponse qui se
 * présente alors est tombée, jamais réacheminée. nat_src[nat_port] est dans
 * les 16 premiers octets (IPv4) ; nat_flow porte 1. */
struct lfw_flow {
    lfw_u64 last_ns;
    lfw_u8 orig_is_a;   /* l'initiateur est l'extrémité « a » de la clé */
    lfw_u8 replied;     /* vu dans les deux sens → established */
    lfw_u8 closing;     /* FIN ou RST vus */
    lfw_u8 nat;         /* v9 : 1 = SNAT posé à la création (egress) */
    lfw_u32 timeout_s;  /* v10 (10.4): per-rule timeout override in seconds (0 = global) */
    lfw_u8 nat_src[16]; /* source d'ORIGINE, avant SNAT (IPv4 : 4 octets) */
    lfw_u16 nat_sport;  /* port source d'origine */
    lfw_u16 _pad2;
};

/* `conns N/fenêtre` (3.5.2) : GCRA par (règle, IP source) sur les créations
 * de flows ; valeur = temps d'arrivée théorique (ns). */
struct lfw_conns_key {
    lfw_u32 rule_id;
    lfw_u8 family;
    lfw_u8 _pad[3];
    lfw_u8 addr[16];
};

#endif /* LFWALL_XDP_ABI_H */
