#include "compiler/maps.hpp"

#include <algorithm>
#include <bit>
#include <format>

namespace fw::compiler {

namespace {

constexpr lfw_u8 verdict_code(ir::Verdict v) {
    switch (v) {
    case ir::Verdict::Allow: return LFW_ALLOW;
    case ir::Verdict::Drop: return LFW_DROP;
    case ir::Verdict::Inspect: return LFW_INSPECT;
    }
    std::unreachable();
}

class Compiler {
public:
    explicit Compiler(const ir::Config& cfg) : cfg_(cfg) {}

    MapImage run() {
        for (const auto& s : cfg_.sets)
            if (s.dynamic)
                img_.dynamic_ids.emplace(s.name, next_dyn_++);
        // Buckets : [0, max_id] pour les règles, puis un slot par chaîne.
        std::uint32_t max_id = 0;
        for (const auto& c : cfg_.chains)
            for (const auto& r : c.rules)
                max_id = std::max(max_id, r.id);
        policy_base_ = max_id + 1;
        img_.limits.resize(policy_base_ + cfg_.chains.size());
        for (const auto& c : cfg_.chains)
            chain(c);
        for (const auto& r : cfg_.routes)
            route(r);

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

    std::uint32_t port_set(const std::vector<ir::PortRange>& ranges) {
        const auto id = next_set_++;
        for (const auto& r : ranges)
            for (std::uint32_t p = r.lo; p <= r.hi; ++p)
                img_.ports.push_back({id, static_cast<lfw_u16>(p), 0});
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

    void addr(const std::optional<ir::Cond<ir::AddrSpec>>& c, lfw_entry& e, lfw_u16 field, lfw_u32& slot, lfw_u16 dyn_flag) {
        if (!c)
            return;
        e.match_mask |= field;
        if (c->negated)
            e.neg_mask |= field;
        if (const auto* ref = std::get_if<ir::SetRef>(&c->value)) {
            bool dynamic = false;
            slot = named(ref->name, dynamic);
            if (dynamic)
                e.flags |= dyn_flag;
        } else {
            slot = cidr_set(std::get<std::vector<net::Cidr>>(c->value));
        }
    }

    void port(const std::optional<ir::Cond<ir::PortSpec>>& c, lfw_entry& e, lfw_u16 field, lfw_u32& slot,
              lfw_u16& lo, lfw_u16& hi, lfw_u16 dyn_flag) {
        if (!c)
            return;
        e.match_mask |= field;
        if (c->negated)
            e.neg_mask |= field;
        if (const auto* ref = std::get_if<ir::SetRef>(&c->value)) {
            bool dynamic = false;
            slot = named(ref->name, dynamic);
            if (dynamic)
                e.flags |= dyn_flag;
            return;
        }
        const auto& ranges = std::get<std::vector<ir::PortRange>>(c->value);
        if (ranges.size() == 1) {
            lo = ranges.front().lo;
            hi = ranges.front().hi;
        } else {
            slot = port_set(ranges);
        }
    }

    lfw_entry entry(const ir::Match& m) {
        lfw_entry e{};
        if (m.proto) {
            e.match_mask |= LFW_F_PROTO;
            e.proto = m.proto->value;
            if (m.proto->negated)
                e.neg_mask |= LFW_F_PROTO;
        }
        addr(m.from, e, LFW_F_SRC, e.src_set, LFW_E_DYN_SRC);
        addr(m.to, e, LFW_F_DST, e.dst_set, LFW_E_DYN_DST);
        port(m.sport, e, LFW_F_SPORT, e.sport_set, e.sport_lo, e.sport_hi, LFW_E_DYN_SPORT);
        port(m.dport, e, LFW_F_DPORT, e.dport_set, e.dport_lo, e.dport_hi, LFW_E_DYN_DPORT);
        if (m.state) {
            e.match_mask |= LFW_F_STATE;
            e.state_mask = m.state->value;
            if (m.state->negated)
                e.neg_mask |= LFW_F_STATE;
        }
        if (m.len) {
            e.match_mask |= LFW_F_LEN;
            e.len_lo = static_cast<lfw_u16>(m.len->value.lo);
            e.len_hi = static_cast<lfw_u16>(m.len->value.hi);
            if (m.len->negated)
                e.neg_mask |= LFW_F_LEN;
        }
        if (m.conns) {
            e.match_mask |= LFW_F_CONNS;
            e.conns_count = static_cast<lfw_u32>(m.conns->value.count);
            e.conns_window_s = m.conns->value.window_s;
            if (m.conns->negated)
                e.neg_mask |= LFW_F_CONNS;
        }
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
        if (!r)
            return {};
        // jetons/ns en Q32 ; rafale = un taux complet de la fenêtre.
        const double per_ns = static_cast<double>(r->count) / (static_cast<double>(r->window_s) * 1e9);
        return {static_cast<lfw_u64>(per_ns * 4294967296.0), r->count};
    }

    void chain(const ir::Chain& c) {
        ChainImage ci{.hook = c.hook, .iface = c.iface};
        ci.value.first_entry = static_cast<lfw_u32>(img_.entries.size());
        // La policy partage l'espace d'ids des règles, au-delà des rule_id.
        ci.value.policy_id = static_cast<lfw_u32>(LFW_POLICY_ID_BASE + img_.chains.size());
        ci.value.policy_verdict = verdict_code(c.policy.verdict);
        ci.value.policy_flags = static_cast<lfw_u8>(mod_flags(c.policy.mods));
        ci.value.policy_limit = static_cast<lfw_u32>(policy_base_ + img_.chains.size());
        img_.limits[ci.value.policy_limit] = limit(c.policy.mods.limit);

        bool prefix_open = true;
        for (const auto& r : c.rules) {
            img_.rules[r.id] = {r.ruleset, c.name, r.name, r.loc};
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
                e.flags |= mod_flags(r.mods);
                if (r.verdict == ir::Verdict::Inspect)
                    e.ttl_s = r.mods.ttl_s.value_or(ir::default_inspect_ttl_s);
                img_.entries.push_back(e);
            }
        }
        ci.value.n_entries = static_cast<lfw_u32>(img_.entries.size()) - ci.value.first_entry;
        img_.chains.push_back(std::move(ci));
    }

    void route(const ir::Route& r) {
        const std::vector<ir::Match> all{ir::Match{}};
        const std::vector<std::string> any_iface{std::string()};
        for (const auto& in : r.in_ifaces.empty() ? any_iface : r.in_ifaces) {
            for (const auto& m : r.dnf.empty() ? all : r.dnf) {
                RouteImage ri{.route_id = r.id, .in_iface = in, .via = r.via};
                ri.value.match = entry(m);
                ri.value.match.rule_id = r.id;
                if (r.gateway) {
                    ri.value.gw_family = r.gateway->family == net::Family::V4 ? 4 : 6;
                    std::ranges::copy(r.gateway->bytes, ri.value.gw);
                }
                img_.routes.push_back(std::move(ri));
            }
        }
    }

    const ir::Config& cfg_;
    MapImage img_;
    std::uint32_t next_set_ = 1;
    std::uint32_t next_dyn_ = 1;
    std::uint32_t policy_base_ = 1;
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
    check("chaînes", chains.size(), LFW_MAX_CHAINS);
    check("entrées DNF", entries.size(), LFW_MAX_ENTRIES);
    check("buckets", limits.size(), LFW_MAX_BUCKETS);
    check("éléments CIDR", cidrs.size(), LFW_MAX_CIDR_ELEMS);
    check("éléments de ports", ports.size(), LFW_MAX_PORT_ELEMS);
    check("routes", routes.size(), LFW_MAX_ROUTES);
    return out;
}

MapImage compile(const ir::Config& cfg) {
    return Compiler(cfg).run();
}

} // namespace fw::compiler
