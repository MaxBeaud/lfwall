#include "ir/ir.hpp"

#include "common/parse.hpp"
#include "common/protocols.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <format>
#include <ranges>
#include <stdexcept>

namespace fw::ir {

std::string_view to_string(Verdict v) noexcept {
    switch (v) {
    case Verdict::Allow: return "allow";
    case Verdict::Drop: return "drop";
    case Verdict::Inspect: return "inspect";
    case Verdict::Reject: return "reject";
    }
    std::unreachable();
}

std::string_view to_string(Hook h) noexcept {
    return h == Hook::Ingress ? "ingress" : "egress";
}

std::string Chain::policy_function() const {
    return named ? std::format("policy_{}", name) : std::format("policy_{}", to_string(hook));
}

std::vector<std::string> Config::inspect_functions() const {
    std::vector<std::string> out;
    for (const auto& c : chains) {
        for (const auto& r : c.rules)
            if (r.verdict == Verdict::Inspect)
                out.push_back(r.name);
        if (c.policy.verdict == Verdict::Inspect)
            out.push_back(c.policy_function());
    }
    std::ranges::sort(out);
    const auto [first, last] = std::ranges::unique(out);
    out.erase(first, last);
    return out;
}

const Set* Config::find_set(std::string_view name) const {
    const auto it = std::ranges::find(sets, name, &Set::name);
    return it == sets.end() ? nullptr : &*it;
}

// ---------------------------------------------------------------------------
// Écriture

namespace {

using json::Array;
using json::Object;
using json::Value;

constexpr std::array state_names{"new", "established", "related", "invalid"};

std::string range_text(std::uint64_t lo, std::uint64_t hi) {
    return lo == hi ? std::to_string(lo) : std::format("{}..{}", lo, hi);
}

Value loc_value(const SourceLoc& l) { return l.to_string(); }

Value rate_value(const Rate& r) {
    return Object{{"count", r.count}, {"window_s", r.window_s}};
}

Value addr_value(const AddrSpec& a) {
    if (const auto* ref = std::get_if<SetRef>(&a))
        return Object{{"set", ref->name}};
    Array out;
    for (const auto& c : std::get<std::vector<net::Cidr>>(a))
        out.emplace_back(c.to_string());
    return out;
}

Value port_value(const PortSpec& p) {
    if (const auto* ref = std::get_if<SetRef>(&p))
        return Object{{"set", ref->name}};
    Array out;
    for (const auto& r : std::get<std::vector<PortRange>>(p))
        out.emplace_back(range_text(r.lo, r.hi));
    return out;
}

Value proto_value(std::uint8_t p) {
    if (const auto n = proto::name_of(p))
        return *n;
    return p;
}

Value state_value(std::uint32_t mask) {
    Array out;
    for (std::size_t i = 0; i < state_names.size(); ++i)
        if (mask & (1u << i))
            out.emplace_back(state_names[i]);
    return out;
}

template <typename T, typename F>
void put_cond(Object& o, std::string_view key, const std::optional<Cond<T>>& c, F&& f) {
    if (!c)
        return;
    Value v = f(c->value);
    if (c->negated)
        v = Object{{"not", std::move(v)}};
    o.emplace_back(std::string(key), std::move(v));
}

// Texte des flags TCP du masque : « syn|ack » (noms de la table commune).
std::string flags_text(std::uint8_t mask) {
    static constexpr std::array<std::pair<std::uint8_t, std::string_view>, 8> names{{
        {0x01, "fin"}, {0x02, "syn"}, {0x04, "rst"}, {0x08, "psh"},
        {0x10, "ack"}, {0x20, "urg"}, {0x40, "ece"}, {0x80, "cwr"},
    }};
    std::string out;
    for (const auto& [bit, name] : names)
        if (mask & bit) {
            if (!out.empty())
                out += '|';
            out += name;
        }
    return out.empty() ? "none" : out;
}

// Texte ICMP : « 8 », « 8/0 », ou les noms usuels si connus du noyau?? — texte
// numérique normalisé (+code) pour un round-trip stable.
std::string icmp_text(const IcmpType& i) {
    std::string out = std::to_string(i.type);
    if (i.code != 0xFF)
        out += std::format("/{}", i.code);
    return out;
}

Value match_value(const Match& m) {
    Object o;
    put_cond(o, "proto", m.proto, proto_value);
    put_cond(o, "from", m.from, addr_value);
    put_cond(o, "to", m.to, addr_value);
    put_cond(o, "sport", m.sport, port_value);
    put_cond(o, "dport", m.dport, port_value);
    put_cond(o, "vlan", m.vlan, port_value);   // v7 : PortSpec réutilisé (ids 0..4094, 0 = none)
    put_cond(o, "cvlan", m.cvlan, port_value);
    put_cond(o, "state", m.state, state_value);
    put_cond(o, "len", m.len, [](const LenRange& l) { return Value(range_text(l.lo, l.hi)); });
    put_cond(o, "conns", m.conns, rate_value);
    put_cond(o, "tcp_flags", m.tcp_flags, [](const TcpFlags& f) { return Value(flags_text(f.mask)); });
    put_cond(o, "icmp", m.icmp, [](const IcmpType& i) { return Value(icmp_text(i)); });
    put_cond(o, "fragment", m.frag, [](std::uint8_t v) { return Value(std::string(v ? "frag" : "first")); });
    return o;
}

Value dnf_value(const std::vector<Match>& dnf) {
    Array out;
    for (const auto& m : dnf)
        out.push_back(match_value(m));
    return out;
}

Value mods_value(const Modifiers& m, bool inspect) {
    Object o;
    if (m.log)
        o.emplace_back("log", true);
    if (m.counter)
        o.emplace_back("counter", true);
    if (m.limit)
        o.emplace_back("limit", rate_value(*m.limit));
    if (m.log_rate)
        o.emplace_back("log_rate", rate_value(*m.log_rate));
    if (m.reject_kind != ir::RejectKind::Auto) {
        const char* k = m.reject_kind == ir::RejectKind::TcpReset              ? "tcp-reset"
                        : m.reject_kind == ir::RejectKind::IcmpPortUnreachable ? "icmp-unreachable"
                                                                              : "icmp-admin-prohibited";
        o.emplace_back("reject_kind", k);
    }
    if (!m.comment.empty())
        o.emplace_back("comment", m.comment);
    if (m.timeout_s)
        o.emplace_back("timeout_s", *m.timeout_s);
    if (inspect) {
        o.emplace_back("ttl_s", m.ttl_s.value_or(default_inspect_ttl_s));
        o.emplace_back("on_miss", to_string(m.on_miss));
    }
    return o;
}

Value rule_value(const Rule& r) {
    const bool inspect = r.verdict == Verdict::Inspect;
    Object o{
        {"id", r.id},
        {"name", r.name},
    };
    if (r.auto_named)
        o.emplace_back("auto_named", true);
    o.emplace_back("ruleset", r.ruleset);
    o.emplace_back("verdict", to_string(r.verdict));
    o.emplace_back("match", dnf_value(r.dnf));
    o.emplace_back("mods", mods_value(r.mods, inspect));
    o.emplace_back("loc", loc_value(r.loc));
    return o;
}

Value chain_value(const Chain& c) {
    Array rules;
    for (const auto& r : c.rules)
        rules.push_back(rule_value(r));
    Object policy{
        {"verdict", to_string(c.policy.verdict)},
        {"mods", mods_value(c.policy.mods, c.policy.verdict == Verdict::Inspect)},
        {"ruleset", c.policy.ruleset},
        {"loc", loc_value(c.policy.loc)},
    };
    Object o{
        {"name", c.name},
        {"named", c.named},
        {"hook", to_string(c.hook)},
        {"iface", c.iface.empty() ? Value(nullptr) : Value(c.iface)},
        {"policy", std::move(policy)},
        {"rules", std::move(rules)},
        {"loc", loc_value(c.loc)},
    };
    // NAT (10.2) : clé omise quand la chaîne n'en a pas — les révisions
    // antérieures restent lisibles telles quelles (schéma inchangé).
    if (c.nat.kind != NatKind::None) {
        Object nat{{"kind", c.nat.kind == NatKind::Masquerade ? "masquerade" : "snat"}};
        if (c.nat.address)
            nat.emplace_back("address", c.nat.address->to_string());
        o.emplace_back("nat", std::move(nat));
    }
    return o;
}

Value route_value(const Route& r) {
    Array in;
    for (const auto& i : r.in_ifaces)
        in.emplace_back(i);
    Object o{{"id", r.id}, {"name", r.name}};
    if (r.auto_named)
        o.emplace_back("auto_named", true);
    o.emplace_back("routeset", r.routeset);
    o.emplace_back("in", std::move(in));
    o.emplace_back("match", dnf_value(r.dnf));
    o.emplace_back("gateway", r.gateway ? Value(r.gateway->to_string()) : Value(nullptr));
    o.emplace_back("via", r.via);
    o.emplace_back("loc", loc_value(r.loc));
    return o;
}

Value set_value(const Set& s) {
    Array elems;
    if (s.kind == SetKind::Cidr)
        for (const auto& c : s.cidrs)
            elems.emplace_back(c.to_string());
    else
        for (const auto& p : s.ports)
            elems.emplace_back(range_text(p.lo, p.hi));
    Object o{
        {"name", s.name},
        {"kind", s.kind == SetKind::Cidr ? "cidr" : "port"},
        {"dynamic", s.dynamic},
        {"scope", s.scope},
        {"elements", std::move(elems)},
        {"loc", loc_value(s.loc)},
    };
    if (!s.domains.empty()) {
        Array doms;
        for (const auto& d : s.domains)
            doms.emplace_back(d);
        o.emplace_back("domains", std::move(doms));
    }
    return o;
}

Value strings(const std::vector<std::string>& v) {
    Array out;
    for (const auto& s : v)
        out.emplace_back(s);
    return out;
}

} // namespace

json::Value to_json(const Config& cfg) {
    Array sets, chains, routes;
    for (const auto& s : cfg.sets)
        sets.push_back(set_value(s));
    for (const auto& c : cfg.chains)
        chains.push_back(chain_value(c));
    for (const auto& r : cfg.routes)
        routes.push_back(route_value(r));
    Object out{
        {"schema", ir_schema},
        {"version", cfg.version},
        {"source", cfg.source_file},
        {"default", cfg.default_verdict ? Value(std::string(to_string(*cfg.default_verdict))) : Value(nullptr)},
        {"root_ruleset", cfg.root_ruleset},
        {"root_routeset", cfg.root_routeset},
        {"rulesets", strings(cfg.rulesets)},
        {"routesets", strings(cfg.routesets)},
        {"sets", std::move(sets)},
        {"chains", std::move(chains)},
        {"routes", std::move(routes)},
        {"inspect_functions", strings(cfg.inspect_functions())},
    };
    if (!cfg.ct_timeouts.empty()) {
        Object ct;
        const auto add = [&](const char* k, std::optional<std::uint32_t> val) {
            if (val)
                ct.emplace_back(k, *val);
        };
        add("default_s", cfg.ct_timeouts.default_s);
        add("tcp_new_s", cfg.ct_timeouts.tcp_new_s);
        add("tcp_established_s", cfg.ct_timeouts.tcp_established_s);
        add("tcp_closing_s", cfg.ct_timeouts.tcp_closing_s);
        add("udp_s", cfg.ct_timeouts.udp_s);
        add("icmp_s", cfg.ct_timeouts.icmp_s);
        out.emplace_back("ct_timeouts", std::move(ct));
    }
    return out;
}

// ---------------------------------------------------------------------------
// Lecture. Les erreurs de forme lèvent ; `from_json` les convertit.

namespace {

struct Bad : std::runtime_error {
    using std::runtime_error::runtime_error;
};

[[noreturn]] void bad(std::string_view what) { throw Bad(std::string(what)); }

SourceLoc parse_loc(const Value& v) {
    // "fichier:ligne:col" — le nom de fichier peut lui-même contenir ':'.
    const auto& s = v.as_string();
    const auto c2 = s.rfind(':');
    const auto c1 = c2 == std::string::npos || c2 == 0 ? std::string::npos : s.rfind(':', c2 - 1);
    if (c1 == std::string::npos)
        return {s, 0, 0};
    const std::string_view sv = s;
    return {s.substr(0, c1), parse_uint<std::size_t>(sv.substr(c1 + 1, c2 - c1 - 1)).value_or(0),
            parse_uint<std::size_t>(sv.substr(c2 + 1)).value_or(0)};
}

std::pair<std::uint64_t, std::uint64_t> parse_range(std::string_view s) {
    const auto dots = s.find("..");
    const auto lo = parse_uint<std::uint64_t>(s.substr(0, dots));
    const auto hi = dots == std::string_view::npos ? lo : parse_uint<std::uint64_t>(s.substr(dots + 2));
    if (!lo || !hi || *lo > *hi)
        bad(std::format("plage invalide : {}", s));
    return {*lo, *hi};
}

Verdict parse_verdict(const Value& v) {
    const auto& s = v.as_string();
    if (s == "allow") return Verdict::Allow;
    if (s == "drop") return Verdict::Drop;
    if (s == "inspect") return Verdict::Inspect;
    if (s == "reject") return Verdict::Reject;
    bad("verdict inconnu : " + s);
}

Hook parse_hook(const Value& v) {
    const auto& s = v.as_string();
    if (s == "ingress") return Hook::Ingress;
    if (s == "egress") return Hook::Egress;
    bad("hook inconnu : " + s);
}

Rate parse_rate(const Value& v) {
    return {static_cast<std::uint64_t>(v["count"].as_int()), static_cast<std::uint32_t>(v["window_s"].as_int())};
}

AddrSpec parse_addr(const Value& v) {
    if (v.is_object())
        return SetRef{v["set"].as_string()};
    std::vector<net::Cidr> out;
    for (const auto& e : v.as_array()) {
        const auto c = net::Cidr::parse(e.as_string());
        if (!c)
            bad("CIDR invalide : " + e.as_string());
        out.push_back(*c);
    }
    return out;
}

PortSpec parse_ports(const Value& v) {
    if (v.is_object())
        return SetRef{v["set"].as_string()};
    std::vector<PortRange> out;
    for (const auto& e : v.as_array()) {
        const auto [lo, hi] = parse_range(e.as_string());
        out.push_back({static_cast<std::uint16_t>(lo), static_cast<std::uint16_t>(hi)});
    }
    return out;
}

std::uint8_t parse_proto(const Value& v) {
    if (v.is_int())
        return static_cast<std::uint8_t>(v.as_int());
    const auto n = proto::by_name(v.as_string());
    if (!n)
        bad("protocole inconnu : " + v.as_string());
    return *n;
}

std::uint32_t parse_state(const Value& v) {
    std::uint32_t mask = 0;
    for (const auto& e : v.as_array()) {
        const auto it = std::ranges::find(state_names, e.as_string());
        if (it == state_names.end())
            bad("état inconnu : " + e.as_string());
        mask |= 1u << (it - state_names.begin());
    }
    return mask;
}

template <typename T, typename F>
void get_cond(const Value& m, std::string_view key, std::optional<Cond<T>>& out, F&& f) {
    const auto* v = m.find(key);
    if (!v)
        return;
    if (const auto* inner = v->find("not"); inner && v->as_object().size() == 1)
        out = Cond<T>{f(*inner), true};
    else
        out = Cond<T>{f(*v), false};
}

// Texte icmp « type » ou « type/code » → IcmpType (code absent = tous).
IcmpType parse_icmp(const Value& v) {
    const std::string_view s = v.as_string();
    IcmpType i{};
    if (const auto slash = s.find('/'); slash != std::string_view::npos) {
        // Sous-vues bornées : pas d'arithmétique de pointeur.
        const auto head = s.substr(0, slash);
        const auto tail = s.substr(slash + 1);
        const auto [t, ec] = std::from_chars(head.begin(), head.end(), i.type);
        const auto [c, ec2] = std::from_chars(tail.begin(), tail.end(), i.code);
        if (ec != std::errc{} || ec2 != std::errc{})
            return i; // invalide : valeurs tronquées, ignorées au pire
    } else {
        const auto [t, ec] = std::from_chars(s.begin(), s.end(), i.type);
        if (ec != std::errc{})
            return i;
    }
    return i;
}

std::vector<Match> parse_dnf(const Value& v) {
    std::vector<Match> out;
    for (const auto& mv : v.as_array()) {
        Match m;
        get_cond(mv, "proto", m.proto, parse_proto);
        get_cond(mv, "from", m.from, parse_addr);
        get_cond(mv, "to", m.to, parse_addr);
        get_cond(mv, "sport", m.sport, parse_ports);
        get_cond(mv, "dport", m.dport, parse_ports);
        get_cond(mv, "vlan", m.vlan, parse_ports);
        get_cond(mv, "cvlan", m.cvlan, parse_ports);
        get_cond(mv, "state", m.state, parse_state);
        get_cond(mv, "len", m.len, [](const Value& l) {
            const auto [lo, hi] = parse_range(l.as_string());
            return LenRange{static_cast<std::uint32_t>(lo), static_cast<std::uint32_t>(hi)};
        });
        get_cond(mv, "conns", m.conns, parse_rate);
        get_cond(mv, "tcp_flags", m.tcp_flags, [](const Value& x) {
            TcpFlags f{};
            for (const auto word : std::views::split(std::string_view(x.as_string()), std::string_view("|"))) {
                static constexpr std::array<std::pair<std::string_view, std::uint8_t>, 8> names{{
                    {"fin", 0x01}, {"syn", 0x02}, {"rst", 0x04}, {"psh", 0x08},
                    {"ack", 0x10}, {"urg", 0x20}, {"ece", 0x40}, {"cwr", 0x80},
                }};
                const std::string_view w(&*word.begin(), static_cast<std::size_t>(std::distance(word.begin(), word.end())));
                for (const auto& [n, bit] : names)
                    if (w == n)
                        f.mask |= bit;
            }
            f.value = f.mask; // tous les flags listés doivent être posés
            return f;
        });
        get_cond(mv, "icmp", m.icmp, parse_icmp);
        get_cond(mv, "fragment", m.frag, [](const Value& x) { return std::uint8_t(x.as_string() == "frag" ? 1 : 0); });
        out.push_back(std::move(m));
    }
    return out;
}

Modifiers parse_mods(const Value& v, bool inspect) {
    Modifiers m;
    if (const auto* x = v.find("log")) m.log = x->as_bool();
    if (const auto* x = v.find("counter")) m.counter = x->as_bool();
    if (const auto* x = v.find("limit")) m.limit = parse_rate(*x);
    if (const auto* x = v.find("log_rate")) m.log_rate = parse_rate(*x);
    if (const auto* x = v.find("reject_kind")) {
        const auto& s = x->as_string();
        if (s == "tcp-reset") m.reject_kind = ir::RejectKind::TcpReset;
        else if (s == "icmp-unreachable") m.reject_kind = ir::RejectKind::IcmpPortUnreachable;
        else if (s == "icmp-admin-prohibited") m.reject_kind = ir::RejectKind::IcmpAdminProhibited;
        else bad("reject_kind inconnu : " + s);
    }
    if (const auto* x = v.find("comment")) m.comment = x->as_string();
    if (const auto* x = v.find("timeout_s"); x && !x->is_null())
        m.timeout_s = static_cast<std::uint32_t>(x->as_int());
    if (inspect) {
        // L'écriture matérialise le TTL par défaut ; on le replie à la lecture.
        if (const auto* x = v.find("ttl_s"); x && x->as_int() != default_inspect_ttl_s)
            m.ttl_s = static_cast<std::uint32_t>(x->as_int());
        if (const auto* x = v.find("on_miss")) m.on_miss = parse_verdict(*x);
    }
    return m;
}

std::vector<std::string> parse_strings(const Value& v) {
    std::vector<std::string> out;
    for (const auto& e : v.as_array())
        out.push_back(e.as_string());
    return out;
}

bool opt_flag(const Value& o, std::string_view key) {
    const auto* v = o.find(key);
    return v && v->as_bool();
}

Config parse_config(const Value& v) {
    if (v["schema"].as_int() != ir_schema)
        bad(std::format("schéma IR {} non supporté", v["schema"].as_int()));
    Config cfg;
    cfg.version = static_cast<int>(v["version"].as_int());
    cfg.source_file = v["source"].as_string();
    // Champs ajoutés après le schéma 1 : absents d'une révision ancienne → défaut.
    if (const auto* d = v.find("default"); d && !d->is_null()) {
        const auto s = d->as_string();
        // `default inspect` est refusé à la résolution ; l'IR stocké ne peut
        // contenir que allow/drop.
        if (s != "allow" && s != "drop")
            bad(std::format("default {} invalide dans l'IR stocké", s));
        cfg.default_verdict = s == "allow" ? Verdict::Allow : Verdict::Drop;
    }
    if (const auto* ct = v.find("ct_timeouts"); ct && ct->is_object()) {
        const auto get = [&](const char* k) -> std::optional<std::uint32_t> {
            const auto* x = ct->find(k);
            if (!x || x->is_null())
                return std::nullopt;
            return static_cast<std::uint32_t>(x->as_int());
        };
        cfg.ct_timeouts.default_s = get("default_s");
        cfg.ct_timeouts.tcp_new_s = get("tcp_new_s");
        cfg.ct_timeouts.tcp_established_s = get("tcp_established_s");
        cfg.ct_timeouts.tcp_closing_s = get("tcp_closing_s");
        cfg.ct_timeouts.udp_s = get("udp_s");
        cfg.ct_timeouts.icmp_s = get("icmp_s");
    }
    cfg.root_ruleset = v["root_ruleset"].as_string();
    cfg.root_routeset = v["root_routeset"].as_string();
    cfg.rulesets = parse_strings(v["rulesets"]);
    cfg.routesets = parse_strings(v["routesets"]);
    for (const auto& sv : v["sets"].as_array()) {
        Set s;
        s.name = sv["name"].as_string();
        s.kind = sv["kind"].as_string() == "cidr" ? SetKind::Cidr : SetKind::Port;
        s.dynamic = sv["dynamic"].as_bool();
        s.scope = sv["scope"].as_string();
        s.loc = parse_loc(sv["loc"]);
        if (s.kind == SetKind::Cidr)
            s.cidrs = std::get<std::vector<net::Cidr>>(parse_addr(sv["elements"]));
        else
            s.ports = std::get<std::vector<PortRange>>(parse_ports(sv["elements"]));
        if (const auto* dv = sv.find("domains"); dv && dv->is_array())
            s.domains = parse_strings(*dv);
        cfg.sets.push_back(std::move(s));
    }
    for (const auto& cv : v["chains"].as_array()) {
        Chain c;
        c.name = cv["name"].as_string();
        c.named = cv["named"].as_bool();
        c.hook = parse_hook(cv["hook"]);
        if (!cv["iface"].is_null())
            c.iface = cv["iface"].as_string();
        c.loc = parse_loc(cv["loc"]);
        const auto& pv = cv["policy"];
        c.policy.verdict = parse_verdict(pv["verdict"]);
        c.policy.mods = parse_mods(pv["mods"], c.policy.verdict == Verdict::Inspect);
        c.policy.ruleset = pv["ruleset"].as_string();
        c.policy.loc = parse_loc(pv["loc"]);
        // NAT (10.2) : absent d'une révision antérieure → aucune.
        if (const auto* nv = cv.find("nat"); nv && !nv->is_null()) {
            const auto& kind = (*nv)["kind"].as_string();
            if (kind == "masquerade") {
                c.nat.kind = NatKind::Masquerade;
            } else if (kind == "snat") {
                c.nat.kind = NatKind::Snat;
                c.nat.address = net::IpAddr::parse((*nv)["address"].as_string());
                if (!c.nat.address)
                    bad("adresse NAT invalide");
            } else {
                bad("nat inconnu : " + kind);
            }
        }
        for (const auto& rv : cv["rules"].as_array()) {
            Rule r;
            r.id = static_cast<std::uint32_t>(rv["id"].as_int());
            r.name = rv["name"].as_string();
            r.auto_named = opt_flag(rv, "auto_named");
            r.ruleset = rv["ruleset"].as_string();
            r.verdict = parse_verdict(rv["verdict"]);
            r.dnf = parse_dnf(rv["match"]);
            r.mods = parse_mods(rv["mods"], r.verdict == Verdict::Inspect);
            r.loc = parse_loc(rv["loc"]);
            c.rules.push_back(std::move(r));
        }
        cfg.chains.push_back(std::move(c));
    }
    for (const auto& rv : v["routes"].as_array()) {
        Route r;
        r.id = static_cast<std::uint32_t>(rv["id"].as_int());
        r.name = rv["name"].as_string();
        r.auto_named = opt_flag(rv, "auto_named");
        r.routeset = rv["routeset"].as_string();
        r.in_ifaces = parse_strings(rv["in"]);
        r.dnf = parse_dnf(rv["match"]);
        if (!rv["gateway"].is_null()) {
            r.gateway = net::IpAddr::parse(rv["gateway"].as_string());
            if (!r.gateway)
                bad("gateway invalide");
        }
        r.via = rv["via"].as_string();
        r.loc = parse_loc(rv["loc"]);
        cfg.routes.push_back(std::move(r));
    }
    return cfg;
}

} // namespace

std::expected<Config, std::string> from_json(const json::Value& v) {
    try {
        return parse_config(v);
    } catch (const Bad& e) {
        return std::unexpected(std::format("IR invalide : {}", e.what()));
    } catch (const std::bad_variant_access&) {
        return std::unexpected(std::string("IR invalide : type JSON inattendu"));
    }
}

} // namespace fw::ir
