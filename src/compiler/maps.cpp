#include "compiler/maps.hpp"

#include <algorithm>
#include <bit>
#include <concepts>
#include <format>
#include <map>
#include <utility>

namespace fw::compiler {

namespace {

constexpr lfw_u8 verdict_code(ir::Verdict v) {
    switch (v) {
    case ir::Verdict::Allow: return LFW_ALLOW;
    case ir::Verdict::Drop: return LFW_DROP;
    case ir::Verdict::Inspect: return LFW_INSPECT;
    case ir::Verdict::Reject: return LFW_REJECT;
    }
    std::unreachable();
}

// Return true if `broad` covers every IP address matched by `narrow`.
// Used by P1 LPM route compilation to omit narrower prefixes shadowed by an
// earlier broader route, preserving exact DSL first-match order in an LPM trie.
bool cidr_contains(const net::Cidr& broad, const net::Cidr& narrow) noexcept {
    if (broad.addr.family != narrow.addr.family || broad.prefix > narrow.prefix)
        return false;
    const std::size_t full_bytes = broad.prefix / 8;
    for (std::size_t b = 0; b < full_bytes; ++b)
        if (broad.addr.bytes[b] != narrow.addr.bytes[b])
            return false;
    const unsigned rem = broad.prefix % 8;
    if (rem != 0) {
        const auto mask = static_cast<std::uint8_t>(0xFFu << (8u - rem));
        if ((broad.addr.bytes[full_bytes] & mask) != (narrow.addr.bytes[full_bytes] & mask))
            return false;
    }
    return true;
}

// O4: deterministic name+kind-stable 32-bit dynamic set ID (FNV-1a, never 0)
// so reordering/renaming/recreating dynamic sets never aliases another set's
// entries in pinned out-of-generation `lfw_dyn_cidrs` / `lfw_dyn_ports`.
std::uint32_t stable_dyn_id(std::string_view name, ir::SetKind kind) noexcept {
    std::uint32_t h = 2166136261u;
    h ^= static_cast<std::uint8_t>(kind == ir::SetKind::Cidr ? 'C' : 'P');
    h *= 16777619u;
    h ^= static_cast<std::uint8_t>(':');
    h *= 16777619u;
    for (const char ch : name) {
        h ^= static_cast<std::uint8_t>(ch);
        h *= 16777619u;
    }
    return h ? h : 1u;
}

class Compiler {
public:
    explicit Compiler(const ir::Config& cfg) : cfg_(cfg) {}

    MapImage run() {
        std::set<std::uint32_t> used_dyn_ids;
        for (const auto& s : cfg_.sets) {
            if (!s.dynamic)
                continue;
            std::uint32_t id = stable_dyn_id(s.name, s.kind);
            while (used_dyn_ids.contains(id) || id == 0)
                ++id;
            used_dyn_ids.insert(id);
            img_.dynamic_ids.emplace(s.name, id);
        }
        // Buckets : [0, max_id] pour les règles, puis un slot par chaîne.
        // O22: cap max_id against corrupt stored revision JSON to avoid OOM resize.
        std::uint32_t max_id = 0;
        for (const auto& c : cfg_.chains)
            for (const auto& r : c.rules)
                if (r.id <= LFW_MAX_ENTRIES)
                    max_id = std::max(max_id, r.id);
        policy_base_ = max_id + 1;
        img_.limits.resize(policy_base_ + cfg_.chains.size());
        for (const auto& c : cfg_.chains)
            chain(c);
        for (const auto& r : cfg_.routes)
            route(r);

        // P1: build O(1) LPM route table (preserving first-match order) or mark
        // policy routesets as eligible for the epoch-tagged LRU route cache.
        img_.route_meta.count = static_cast<lfw_u32>(img_.routes.size());
        if (!img_.routes.empty()) {
            if (all_lpm_) {
                std::vector<net::Cidr> accepted;
                accepted.reserve(lpm_candidates_.size());
                for (const auto& [c, ridx] : lpm_candidates_) {
                    const bool shadowed = std::ranges::any_of(
                        accepted, [&](const net::Cidr& prev) { return cidr_contains(prev, c); });
                    if (shadowed)
                        continue;
                    accepted.push_back(c);
                    lfw_route_lpm_key k{};
                    k.prefixlen = LFW_ROUTE_LPM_FIXED_BITS + c.prefix;
                    k.family = c.addr.family == net::Family::V4 ? 4 : 6;
                    std::ranges::copy(c.addr.bytes, k.addr);
                    img_.route_lpm.emplace_back(k, ridx);
                }
                img_.route_meta.lpm_only = 1;
            } else if (all_cacheable_) {
                img_.route_meta.cacheable = 1;
            }
        }

        // M7.2 (SPEC 10.4): compile global conntrack timeouts (0 = built-in default in BPF).
        const auto ns_or = [](std::optional<std::uint32_t> s, lfw_u64 fallback) noexcept -> lfw_u64 {
            return s ? static_cast<lfw_u64>(*s) * 1'000'000'000ull : fallback;
        };
        const lfw_u64 def_ns = ns_or(cfg_.ct_timeouts.default_s, LFW_CT_OTHER_NS);
        img_.ct_timeouts = {
            .tcp_new_ns = ns_or(cfg_.ct_timeouts.tcp_new_s, def_ns),
            .tcp_established_ns = ns_or(cfg_.ct_timeouts.tcp_established_s, LFW_CT_TCP_ESTABLISHED_NS),
            .tcp_closing_ns = ns_or(cfg_.ct_timeouts.tcp_closing_s, LFW_CT_CLOSING_NS),
            .udp_ns = ns_or(cfg_.ct_timeouts.udp_s, def_ns),
            .icmp_ns = ns_or(cfg_.ct_timeouts.icmp_s, def_ns),
            .other_ns = def_ns,
        };

        // Maps internes dimensionnées au contenu (5.1) ; jamais vides : le
        // noyau refuse max_entries == 0.
        const auto at_least_one = [](std::size_t n) { return static_cast<std::uint32_t>(std::max<std::size_t>(n, 1)); };
        img_.sizes = {
            .chains = at_least_one(img_.chains.size()),
            .entries = at_least_one(img_.entries.size()),
            .limits = at_least_one(img_.limits.size()),
            .cidrs = at_least_one(img_.cidrs.size()),
            .ports = at_least_one(img_.ports.size()),
            .routes = at_least_one(img_.routes.size()),
            .route_lpm = at_least_one(img_.route_lpm.size()),
        };
        return std::move(img_);
    }

private:
    std::uint32_t cidr_set(const std::vector<net::Cidr>& cidrs) {
        const auto id = next_set_++;
        for (const auto& c : cidrs) {
            lfw_lpm_key k{};
            k.set_id = std::byteswap(id); // ordre réseau : les bits de poids fort d'abord
            k.family = c.addr.family == net::Family::V4 ? 4 : 6;
            k.prefixlen = LFW_LPM_FIXED_BITS + c.prefix;
            std::ranges::copy(c.addr.bytes, k.addr);
            img_.cidrs.push_back(k);
        }
        return id;
    }

    // Bitmap de 65 536 bits ; seuls les mots non nuls sont émis, donc au plus
    // 1024 entrées par set même pour `1..65535`.
    std::uint32_t port_set(const std::vector<ir::PortRange>& ranges) {
        const auto id = next_set_++;
        std::map<std::uint32_t, lfw_u64> words;
        for (const auto& r : ranges) {
            for (std::uint32_t p = r.lo; p <= r.hi;) {
                const std::uint32_t word = p >> 6, first = p & 63;
                const std::uint32_t last = std::min<std::uint32_t>(63, first + (r.hi - p));
                const lfw_u64 span = last - first == 63 ? ~lfw_u64{0} : ((lfw_u64{1} << (last - first + 1)) - 1);
                words[word] |= span << first;
                p += last - first + 1;
            }
        }
        for (const auto& [word, bits] : words)
            img_.ports.push_back({lfw_portmap_key{id, word}, bits});
        return id;
    }

    // Set nommé statique : compilé une fois, partagé par toutes les entrées.
    std::uint32_t named(const std::string& name, bool& dynamic) {
        if (const auto it = img_.dynamic_ids.find(name); it != img_.dynamic_ids.end()) {
            dynamic = true;
            return it->second;
        }
        dynamic = false;
        if (const auto it = img_.set_ids.find(name); it != img_.set_ids.end())
            return it->second;
        const auto* s = cfg_.find_set(name);
        const auto id = s->kind == ir::SetKind::Cidr ? cidr_set(s->cidrs) : port_set(s->ports);
        img_.set_ids.emplace(name, id);
        return id;
    }

    // Champ présent : bit de présence, bit de négation, puis charge utile.
    template <typename T, std::invocable<const T&> Fill>
    static void field(lfw_entry& e, lfw_u16 bit, const std::optional<ir::Cond<T>>& c, Fill&& fill) {
        if (!c)
            return;
        e.match_mask |= bit;
        if (c->negated)
            e.neg_mask |= bit;
        std::forward<Fill>(fill)(c->value);
    }

    // Set nommé → id (et drapeau « dynamique ») ; sinon littéral compilé par `literal`.
    template <typename Spec, typename Literal>
    lfw_u32 set_slot(const Spec& spec, lfw_entry& e, lfw_u16 dyn_flag, Literal&& literal) {
        if (const auto* ref = std::get_if<ir::SetRef>(&spec)) {
            bool dynamic = false;
            const auto id = named(ref->name, dynamic);
            if (dynamic)
                e.flags |= dyn_flag;
            return id;
        }
        return std::forward<Literal>(literal)(spec);
    }

    lfw_entry entry(const ir::Match& m) {
        lfw_entry e{};
        const auto cidrs = [&](const ir::AddrSpec& s) { return cidr_set(std::get<std::vector<net::Cidr>>(s)); };
        // Une plage unique reste inline (aucun lookup) ; sinon bitmap.
        const auto ports = [&](const ir::PortSpec& s, lfw_u32& slot, lfw_u16& lo, lfw_u16& hi, lfw_u16 dyn) {
            const auto* ranges = std::get_if<std::vector<ir::PortRange>>(&s);
            if (ranges && ranges->size() == 1) {
                lo = ranges->front().lo;
                hi = ranges->front().hi;
            } else {
                slot = set_slot(s, e, dyn, [&](const ir::PortSpec& lit) {
                    return port_set(std::get<std::vector<ir::PortRange>>(lit));
                });
            }
        };

        field(e, LFW_F_PROTO, m.proto, [&](std::uint8_t p) { e.proto = p; });
        field(e, LFW_F_SRC, m.from, [&](const ir::AddrSpec& s) { e.src_set = set_slot(s, e, LFW_E_DYN_SRC, cidrs); });
        field(e, LFW_F_DST, m.to, [&](const ir::AddrSpec& s) { e.dst_set = set_slot(s, e, LFW_E_DYN_DST, cidrs); });
        field(e, LFW_F_SPORT, m.sport, [&](const ir::PortSpec& s) { ports(s, e.sport_set, e.sport_lo, e.sport_hi, LFW_E_DYN_SPORT); });
        field(e, LFW_F_DPORT, m.dport, [&](const ir::PortSpec& s) { ports(s, e.dport_set, e.dport_lo, e.dport_hi, LFW_E_DYN_DPORT); });
        field(e, LFW_F_STATE, m.state, [&](std::uint32_t mask) { e.state_mask = mask; });
        field(e, LFW_F_LEN, m.len, [&](const ir::LenRange& l) {
            e.len_lo = static_cast<lfw_u16>(l.lo);
            e.len_hi = static_cast<lfw_u16>(l.hi);
        });
        field(e, LFW_F_CONNS, m.conns, [&](const ir::Rate& r) {
            e.conns_count = static_cast<lfw_u32>(std::min<std::uint64_t>(r.count, std::numeric_limits<lfw_u32>::max()));
            e.conns_window_s = r.window_s;
        });
        field(e, LFW_F_TCPFLAGS, m.tcp_flags, [&](const ir::TcpFlags& f) {
            // Tous les flags du masque doivent être posés : valeur = masque.
            e.tcp_mask = f.mask;
            e.tcp_value = f.value;
        });
        field(e, LFW_F_ICMP, m.icmp, [&](const ir::IcmpType& i) {
            e.icmp_type = i.type;
            e.icmp_code = i.code; // 0xFF = tous (le noyau ne compare que type)
        });
        field(e, LFW_F_FRAG, m.frag, [](std::uint8_t) {}); // bit seul, aucun champ
        // v7 : vlan/cvlan réutilisent la mécanique des ports (plage inline ou
        // bitmap de set ; id 0 = non taggé).
        field(e, LFW_F_VLAN, m.vlan, [&](const ir::PortSpec& s) { ports(s, e.vlan_set, e.vlan_lo, e.vlan_hi, 0); });
        field(e, LFW_F_CVLAN, m.cvlan, [&](const ir::PortSpec& s) { ports(s, e.cvlan_set, e.cvlan_lo, e.cvlan_hi, 0); });
        return e;
    }

    static lfw_u16 mod_flags(const ir::Modifiers& m) {
        lfw_u16 f = 0;
        if (m.log) f |= LFW_E_LOG;
        if (m.limit) f |= LFW_E_LIMIT;
        if (m.on_miss == ir::Verdict::Allow) f |= LFW_E_ONMISS_ALLOW;
        return f;
    }

    static lfw_limit limit(const std::optional<ir::Rate>& r) {
        return r ? gcra(*r) : lfw_limit{};
    }

    void chain(const ir::Chain& c) {
        ChainImage ci{.hook = c.hook, .iface = c.iface};
        ci.value.first_entry = static_cast<lfw_u32>(img_.entries.size());
        // La policy partage l'espace d'ids des règles, au-delà des rule_id.
        ci.value.policy_id = static_cast<lfw_u32>(LFW_POLICY_ID_BASE + img_.chains.size());
        ci.value.policy_verdict = verdict_code(c.policy.verdict);
        ci.value.policy_flags = static_cast<lfw_u8>(mod_flags(c.policy.mods));
        ci.value.policy_reject_kind = static_cast<lfw_u8>(c.policy.mods.reject_kind);
        ci.value.policy_timeout_s = c.policy.mods.timeout_s.value_or(0);
        ci.value.policy_limit = static_cast<lfw_u32>(policy_base_ + img_.chains.size());
        img_.limits[ci.value.policy_limit] = limit(c.policy.mods.limit);
        // NAT IPv4 (10.2) : `snat` porte son adresse dès la compilation ;
        // `masquerade` la reçoit du loader au déploiement (adresse courante de
        // l'interface, relue par netlink).
        ci.value.nat_kind = static_cast<lfw_u8>(c.nat.kind);
        if (c.nat.address)
            std::ranges::copy(c.nat.address->bytes, ci.value.nat_ip);

        bool prefix_open = true;
        for (const auto& r : c.rules) {
            img_.rules[r.id] = {r.ruleset, c.name, r.name, r.mods.comment, r.loc};
            img_.limits[r.id] = limit(r.mods.limit);

            const bool eligible = offload_eligible(r, cfg_);
            ci.offload_eligible += eligible;
            prefix_open = prefix_open && eligible;
            ci.offload_prefix += prefix_open;

            // DNF vide = matche tout : une entrée sans champ.
            const std::vector<ir::Match> all{ir::Match{}};
            for (const auto& m : r.dnf.empty() ? all : r.dnf) {
                auto e = entry(m);
                e.rule_id = r.id;
                e.verdict = verdict_code(r.verdict);
                e.reject_kind = r.verdict == ir::Verdict::Reject ? static_cast<lfw_u8>(r.mods.reject_kind) : 0;
                e.flags |= mod_flags(r.mods);
                e.timeout_s = r.mods.timeout_s.value_or(0);
                if (r.verdict == ir::Verdict::Inspect)
                    e.ttl_s = r.mods.ttl_s.value_or(ir::default_inspect_ttl_s);
                img_.entries.push_back(e);
            }
        }
        ci.value.n_entries = static_cast<lfw_u32>(img_.entries.size()) - ci.value.first_entry;
        img_.chains.push_back(std::move(ci));
    }

    void route(const ir::Route& r) {
        constexpr lfw_u16 kVolatileFields =
            LFW_F_STATE | LFW_F_LEN | LFW_F_CONNS | LFW_F_TCPFLAGS | LFW_F_ICMP | LFW_F_FRAG;
        constexpr lfw_u16 kDynFlags = LFW_E_DYN_SRC | LFW_E_DYN_DST | LFW_E_DYN_SPORT | LFW_E_DYN_DPORT;
        const std::vector<ir::Match> all{ir::Match{}};
        const std::vector<std::string> any_iface{std::string()};
        for (const auto& in : r.in_ifaces.empty() ? any_iface : r.in_ifaces) {
            for (const auto& m : r.dnf.empty() ? all : r.dnf) {
                const auto ridx = static_cast<lfw_u32>(img_.routes.size());
                RouteImage ri{.route_id = r.id, .in_iface = in, .via = r.via};
                ri.value.match = entry(m);
                ri.value.match.rule_id = r.id;
                if (r.gateway) {
                    ri.value.gw_family = r.gateway->family == net::Family::V4 ? 4 : 6;
                    std::ranges::copy(r.gateway->bytes, ri.value.gw);
                }
                if ((ri.value.match.match_mask & kVolatileFields) || (ri.value.match.flags & kDynFlags))
                    all_cacheable_ = false;
                if (all_lpm_) {
                    const bool is_default = (ri.value.match.match_mask == 0);
                    const bool is_dst_only = (ri.value.match.match_mask == LFW_F_DST) &&
                                             (ri.value.match.neg_mask == 0) &&
                                             ((ri.value.match.flags & LFW_E_DYN_DST) == 0);
                    if (!in.empty() || (!is_default && !is_dst_only)) {
                        all_lpm_ = false;
                    } else if (is_default) {
                        lpm_candidates_.push_back({net::Cidr{net::IpAddr{net::Family::V4, {}}, 0}, ridx});
                        lpm_candidates_.push_back({net::Cidr{net::IpAddr{net::Family::V6, {}}, 0}, ridx});
                    } else {
                        const std::vector<net::Cidr>* cidrs = nullptr;
                        if (const auto* lit = std::get_if<std::vector<net::Cidr>>(&m.to->value)) {
                            cidrs = lit;
                        } else if (const auto* ref = std::get_if<ir::SetRef>(&m.to->value)) {
                            if (const auto* s = cfg_.find_set(ref->name); s && !s->dynamic)
                                cidrs = &s->cidrs;
                        }
                        if (!cidrs) {
                            all_lpm_ = false;
                        } else {
                            for (const auto& c : *cidrs)
                                lpm_candidates_.emplace_back(c, ridx);
                        }
                    }
                }
                img_.routes.push_back(std::move(ri));
            }
        }
    }

    const ir::Config& cfg_;
    MapImage img_;
    std::uint32_t next_set_ = 1;
    std::uint32_t policy_base_ = 1;
    bool all_lpm_ = true;
    bool all_cacheable_ = true;
    std::vector<std::pair<net::Cidr, lfw_u32>> lpm_candidates_;
};

} // namespace

bool offload_eligible(const ir::Rule& r, const ir::Config& cfg) {
    if (r.verdict == ir::Verdict::Inspect || r.mods.log || r.mods.limit)
        return false;
    const auto static_set = [&](const auto& cond) {
        if (!cond)
            return true;
        if (const auto* ref = std::get_if<ir::SetRef>(&cond->value)) {
            const auto* s = cfg.find_set(ref->name);
            return s && !s->dynamic;
        }
        return true;
    };
    return std::ranges::all_of(r.dnf, [&](const ir::Match& m) {
        return !m.state && !m.conns && static_set(m.from) && static_set(m.to) && static_set(m.sport) &&
               static_set(m.dport);
    });
}

std::vector<std::string> MapImage::overflows() const {
    std::vector<std::string> out;
    const auto check = [&](std::string_view what, std::size_t n, std::size_t max) {
        if (n > max)
            out.push_back(std::format("{} : {} (max {})", what, n, max));
    };
    check("chaînes", chains.size() + (has_hook_defaults() ? 2 : 0) /* sentinelles */, LFW_MAX_CHAINS);
    check("entrées DNF", entries.size(), LFW_MAX_ENTRIES);
    check("buckets", limits.size(), LFW_MAX_BUCKETS);
    check("éléments CIDR", cidrs.size(), LFW_MAX_CIDR_ELEMS);
    check("mots de bitmap de ports", ports.size(), LFW_MAX_PORT_WORDS);
    check("routes", routes.size(), LFW_MAX_ROUTES);
    check("entrées LPM de routes", route_lpm.size(), LFW_MAX_CIDR_ELEMS);
    return out;
}

bool MapImage::needs_flows() const noexcept {
    // NAT (10.2) : la table de flows est la seule source de l'état NAT — sans
    // elle, aucune réponse ne peut être dé-NATée.
    if (std::ranges::any_of(chains, [](const ChainImage& c) { return c.value.nat_kind != LFW_NAT_NONE; }))
        return true;
    return std::ranges::any_of(entries, [](const lfw_entry& e) { return e.match_mask & (LFW_F_STATE | LFW_F_CONNS); });
}

lfw_limit gcra(const ir::Rate& r) noexcept {
    const lfw_u64 window_ns = static_cast<lfw_u64>(r.window_s) * 1'000'000'000ull;
    const lfw_u64 count = std::max<lfw_u64>(r.count, 1);
    const lfw_u64 interval = std::max<lfw_u64>(window_ns / count, 1);
    return {interval, window_ns > interval ? window_ns - interval : 0};
}

MapImage compile(const ir::Config& cfg) {
    auto img = Compiler(cfg).run();
    if (cfg.default_verdict) {
        // `default drop|allow` (M3, résolu par le semi) : les deux hooks prennent
        // ce verdict par défaut (inspect interdit à la résolution) ; le loader
        // écrit les pseudo-chaînes sentinelle et élargit l'attachement (M3.3).
        const lfw_u8 v = *cfg.default_verdict == ir::Verdict::Allow ? LFW_ALLOW : LFW_DROP;
        img.hook_defaults = {{v, v}};
        // Les sentinelles vivent dans la même map interne de chaînes : comptées
        // dans sa taille (sinon la 2e écriture rebute en E2BIG). Le dépassement
        // de LFW_MAX_CHAINS est alors refusé par overflows() au déploiement.
        img.sizes.chains = static_cast<std::uint32_t>(img.chains.size() + 2);
    }
    return img;
}

} // namespace fw::compiler
