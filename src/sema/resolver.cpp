#include "sema/resolver.hpp"

#include "common/protocols.hpp"
#include "daemon/dns_resolver.hpp"

#include <algorithm>
#include <format>
#include <functional>
#include <map>
#include <memory>
#include <ranges>
#include <unordered_map>

namespace fw::sema {

namespace {

using ir::Hook;
using ir::Verdict;

// --- Hiérarchie de modules (rulesets ou routesets) ---------------------------------

struct ModuleBase {
    std::string name;
    SourceLoc loc;
    std::vector<ast::Parent> parents;
};

// Un module héritable : ruleset ou routeset.
template <typename M>
concept Module = std::derived_from<M, ModuleBase>;

// Linéarisation : enfant d'abord, parents gauche→droite, chaque ancêtre une
// seule fois et après tous ses descendants (« l'ancêtre le plus profond en
// dernier », diamant autorisé). Cycles et parents inconnus sont signalés.
// Le graphe est figé après la collecte : linéarisations et ensembles
// d'ancêtres sont mémoïsés.
template <Module M>
class Hierarchy {
public:
    Hierarchy(std::string_view kind, Diagnostics& d) : kind_(kind), d_(d) {}

    void add(const M* m) { modules_[m->name] = m; }
    [[nodiscard]] const M* find(std::string_view name) const {
        const auto it = modules_.find(name);
        return it == modules_.end() ? nullptr : it->second;
    }
    [[nodiscard]] auto names() const { return modules_ | std::views::keys; }

    // Vérifie parents et cycles depuis `root`.
    void check(const std::string& root) {
        std::map<std::string, int> color; // 0 blanc, 1 gris, 2 noir
        std::function<void(const M&)> dfs = [&](const M& m) {
            color[m.name] = 1;
            for (const auto& p : m.parents) {
                const auto* pm = find(p.name);
                if (!pm) {
                    const auto best = closest_match(p.name, names());
                    d_.error(p.loc, Code::RulesetUnknown, std::format("{} parent inconnu « {} »", kind_, p.name),
                             best.empty() ? std::string() : did_you_mean(p.name, best));
                    bad_.insert(p.name);
                } else if (color[p.name] == 1) {
                    d_.error(p.loc, Code::RulesetCycle,
                             std::format("cycle d'héritage : « {} » extends « {} »", m.name, p.name));
                    bad_.insert(p.name);
                } else if (color[p.name] == 0) {
                    dfs(*pm);
                }
            }
            color[m.name] = 2;
        };
        if (const auto* r = find(root))
            dfs(*r);
    }

    // `target` est-il `from` ou l'un de ses ancêtres ? Non mémoïsé : sert
    // avant que le graphe soit figé (ajout des racines additionnelles).
    [[nodiscard]] bool reaches(const std::string& from, const std::string& target) const {
        std::set<std::string> seen;
        const std::function<bool(const std::string&)> dfs = [&](const std::string& n) {
            if (n == target)
                return true;
            const auto* m = find(n);
            if (!m || !seen.insert(n).second)
                return false;
            return std::ranges::any_of(m->parents, [&](const ast::Parent& p) { return dfs(p.name); });
        };
        return dfs(from);
    }

    [[nodiscard]] const std::vector<std::string>& linearize(const std::string& root) const {
        if (const auto it = lin_cache_.find(root); it != lin_cache_.end())
            return it->second;
        std::vector<std::string> post;
        std::set<std::string> seen;
        std::function<void(const std::string&)> dfs = [&](const std::string& name) {
            seen.insert(name);
            const auto* m = find(name);
            if (!m)
                return;
            for (const auto& p : m->parents | std::views::reverse)
                if (!seen.contains(p.name) && find(p.name) && !bad_.contains(p.name))
                    dfs(p.name);
            post.push_back(name);
        };
        dfs(root);
        std::ranges::reverse(post);
        return lin_cache_[root] = std::move(post);
    }

    [[nodiscard]] bool is_strict_ancestor(const std::string& anc, const std::string& of) const {
        auto it = anc_cache_.find(of);
        if (it == anc_cache_.end()) {
            const auto& lin = linearize(of);
            it = anc_cache_.emplace(of, std::set<std::string>(std::next(lin.begin()), lin.end())).first;
        }
        return it->second.contains(anc);
    }

    // Attribut hérité en cascade : celui du module s'il le déclare, sinon le
    // premier parent (gauche→droite, récursivement) qui en déclare un.
    // `own(m)` renvoie un std::optional.
    template <typename F>
    [[nodiscard]] auto inherited(const std::string& name, F&& own) const -> std::invoke_result_t<F&, const M&> {
        std::set<std::string> visiting;
        const std::function<std::invoke_result_t<F&, const M&>(const std::string&)> walk =
            [&](const std::string& n) -> std::invoke_result_t<F&, const M&> {
            const auto* m = find(n);
            if (!m || !visiting.insert(n).second) // inconnu ou cycle (déjà signalé)
                return std::nullopt;
            if (auto v = own(*m))
                return v;
            for (const auto& p : m->parents)
                if (auto v = walk(p.name))
                    return v;
            return std::nullopt;
        };
        return walk(name);
    }

private:
    std::string_view kind_;
    Diagnostics& d_;
    std::map<std::string, const M*, std::less<>> modules_;
    std::set<std::string> bad_;
    mutable std::map<std::string, std::vector<std::string>> lin_cache_;
    mutable std::map<std::string, std::set<std::string>> anc_cache_;
};

// Fusion héritée (3.4 point 3, 3.11) : éléments de chaque module dans l'ordre
// de linéarisation (enfant d'abord), puis retraits par nom (`unrule`,
// `unroute`), chacun limité aux éléments venus d'ancêtres stricts du module
// qui retire. Un retrait sans cible appelle `missing` (erreur 3.8).
template <typename Item>
struct Inherited {
    Item item;
    std::string origin;
};

template <Module M, typename Item, typename ItemsOf, typename RemovalsOf, typename NameOf, typename Missing>
[[nodiscard]] std::vector<Inherited<Item>> merge_inherited(const Hierarchy<M>& h, const std::vector<std::string>& lin,
                                                           ItemsOf&& items_of, RemovalsOf&& removals_of,
                                                           NameOf&& name_of, Missing&& missing) {
    std::vector<Inherited<Item>> merged;
    for (const auto& mod : lin)
        for (const auto& item : items_of(mod))
            merged.push_back({item, mod});
    for (const auto& mod : lin)
        for (const auto* removal : removals_of(mod)) {
            const auto n = std::erase_if(merged, [&](const Inherited<Item>& x) {
                return name_of(x.item) == removal->name && h.is_strict_ancestor(x.origin, mod);
            });
            if (n == 0)
                missing(*removal);
        }
    return merged;
}

struct Ruleset : ModuleBase {
    std::vector<const ast::SetDecl*> sets;
    std::vector<const ast::MacroDecl*> macros;
    std::vector<const ast::ChainDecl*> chains;
};

struct Routeset : ModuleBase {
    std::vector<ast::Iface> on;
    std::optional<std::string> via;
    std::vector<const ast::RouteStmt*> routes;
    std::vector<const ast::UnrouteStmt*> unroutes;
};

// --- Table de noms ----------------------------------------------------------------

struct Decl {
    const ast::SetDecl* set = nullptr;
    const ast::MacroDecl* macro = nullptr;
    std::string owner; // module déclarant

    [[nodiscard]] std::uint64_t seq() const { return set ? set->seq : macro->seq; }
    [[nodiscard]] const SourceLoc& loc() const { return set ? set->loc : macro->loc; }
    friend bool operator==(const Decl& a, const Decl& b) { return a.set == b.set && a.macro == b.macro; }
};

using Table = std::map<std::string, Decl, std::less<>>;

// --- Expansion -----------------------------------------------------------------------

using Env = std::map<std::string, ast::Arg, std::less<>>;

// Règle après expansion des macros, avant mise en IR.
struct Expanded {
    const ast::RuleStmt* stmt = nullptr;
    std::shared_ptr<const Env> env;   // non nul : règle issue d'une macro
    SourceLoc loc;                    // position d'usage (macro) ou de la règle
    std::uint64_t seq = 0;            // ordre d'usage, pour « set déclaré après usage »
    std::string module;               // ruleset d'origine
};

struct ModChain {
    const ast::ChainDecl* decl = nullptr;
    std::vector<Expanded> rules;
    const ast::PolicyStmt* policy = nullptr;
    // NAT IPv4 (10.2) : clause de chaîne, au plus une par corps.
    const ast::MasqueradeStmt* masquerade = nullptr;
    const ast::SnatStmt* snat = nullptr;
    std::vector<const ast::UnruleStmt*> unrules;
};

using ChainKey = std::pair<Hook, std::string>;

// --- Résolveur -------------------------------------------------------------------------

class Resolver {
public:
    Resolver(const ast::File& f, const Options& o, Diagnostics& d)
        : file_(f), opts_(o), d_(d), rulesets_h_("ruleset", d), routesets_h_("routeset", d) {}

    ir::Config run();

private:
    // collecte
    void collect(const std::vector<ast::Item>& items, Ruleset& into);
    void declare(Ruleset& m, std::string_view name, const SourceLoc& loc);

    // noms
    const Table& table(const std::string& module);
    const Decl* lookup(std::string_view name) const;
    void check_order(const Decl& d, const std::string& use_module, std::uint64_t use_seq, const SourceLoc& use_loc,
                     std::string_view what);

    // sets
    struct CompiledSet {
        ir::Set set;
        bool kind_known = false;
    };
    const CompiledSet& compile_set(const ast::SetDecl& s, const std::string& owner);
    std::optional<ir::SetRef> use_set(std::string_view name, ir::SetKind kind, const Expanded& ctx,
                                      const SourceLoc& loc);

    // expansion
    void expand(const std::vector<ast::ChainStmt>& body, const std::string& module, ModChain& out);
    void expand_use(const ast::MacroUse& u, const std::shared_ptr<const Env>& env, const SourceLoc& use_loc,
                    std::uint64_t use_seq, const std::string& module, std::vector<std::string>& stack,
                    std::vector<Expanded>& out);

    // IR
    std::optional<std::vector<ir::Match>> dnf(const ast::Expr& e, const Expanded& ctx, bool route);
    std::optional<ir::Match> conj(const ast::Conj& c, const Expanded& ctx, bool route);
    const ast::Arg* bound(const Expanded& ctx, const std::string& name) const;
    void bad_arg(const ast::Arg& a, std::string_view param, std::string_view expected, const SourceLoc& loc);

    void build_chains(ir::Config& cfg);
    std::optional<ir::Policy> effective_policy(const std::string& module, const ChainKey& key);
    void chain_warnings(const ir::Chain& c);
    void build_routes(ir::Config& cfg);
    template <Module M>
    void add_extra_roots(Hierarchy<M>& h, M& root, const std::vector<std::string>& extras, std::string_view kind);

    const ast::File& file_;
    const Options& opts_;
    Diagnostics& d_;

    Ruleset root_rs_;
    std::map<std::string, std::unique_ptr<Ruleset>> rulesets_;
    Routeset root_rt_;
    std::map<std::string, std::unique_ptr<Routeset>> routesets_;
    Hierarchy<Ruleset> rulesets_h_;
    Hierarchy<Routeset> routesets_h_;

    std::string root_;
    std::vector<std::string> lin_;
    std::map<std::string, Table> tables_;
    std::map<std::pair<std::string, ChainKey>, ModChain> modchains_;
    std::map<std::pair<std::string, ChainKey>, std::optional<ir::Policy>> policies_;
    std::map<const ast::SetDecl*, CompiledSet> compiled_sets_;
    std::map<std::string, ir::Set> used_sets_;
    bool routes_mode_ = false; // vrai pendant la résolution des routes : scope = fichier
    // `default drop|allow` du fichier (M3) — au plus un post-fusion.
    std::optional<std::pair<ir::Verdict, SourceLoc>> file_default_;
    // `ct timeouts { ... }` du fichier (M7.2, SPEC 10.4) — au plus un.
    std::optional<std::pair<ir::CtTimeouts, SourceLoc>> file_ct_timeouts_;
};

// --- Collecte -------------------------------------------------------------------------

void Resolver::declare(Ruleset& m, std::string_view name, const SourceLoc& loc) {
    const auto clash = std::ranges::any_of(m.sets, [&](auto* s) { return s->name == name; }) ||
                       std::ranges::any_of(m.macros, [&](auto* x) { return x->name == name; }) ||
                       std::ranges::any_of(m.chains, [&](auto* c) { return c->name == name; });
    if (clash)
        d_.error(loc, Code::DuplicateIdentifier,
                 std::format("identifiant « {} » déjà déclaré dans le ruleset « {} »", name, m.name));
}

void Resolver::collect(const std::vector<ast::Item>& items, Ruleset& into) {
    for (const auto& item : items) {
        std::visit(
            [&]<typename T>(const T& x) {
                if constexpr (std::same_as<T, ast::DefaultStmt>) {
                    // `default` : verdict par défaut des hooks (M3). Au plus un.
                    if (file_default_) {
                        d_.error(x.loc, Code::PolicyDuplicate,
                                 std::format("'default' déjà déclaré ({})", file_default_->second.to_string()));
                        return;
                    }
                    if (x.verdict == ir::Verdict::Inspect) {
                        d_.error(x.loc, Code::PolicyInspectNoLimit,
                                 "'default inspect' interdit : tout le trafic résiduel serait envoyé au démon (3.6)",
                                 "utilisez 'default drop' ou 'default allow'");
                        return;
                    }
                    // `default reject` n'a pas de sens : le verdict par défaut
                    // d'un hook est allow ou drop (3.6). Le compilateur le
                    // ramenait silencieusement à drop — refus explicite plutôt
                    // qu'un no-op silencieux (definition of done 1.0).
                    if (x.verdict == ir::Verdict::Reject) {
                        d_.error(x.loc, Code::ModifierInvalid,
                                 "'default reject' non supporté : le verdict par défaut d'un hook est 'allow' ou 'drop' (3.6)",
                                 "utilisez 'default drop' ou 'default allow'");
                        return;
                    }
                    if (x.verdict == ir::Verdict::Allow)
                        d_.warning(x.loc, Code::WarnOnMissAllow,
                                   "'default allow' : trafic accepté par défaut partout où aucune règle ne matche (fail-open)");
                    file_default_ = {x.verdict, x.loc};
                } else if constexpr (std::same_as<T, ast::CtTimeoutsStmt>) {
                    if (file_ct_timeouts_) {
                        d_.error(x.loc, Code::PolicyDuplicate,
                                 std::format("'ct timeouts' already declared ({})",
                                             file_ct_timeouts_->second.to_string()));
                        return;
                    }
                    file_ct_timeouts_ = {x.timeouts, x.loc};
                } else if constexpr (std::same_as<T, ast::SetDecl>) {
                    declare(into, x.name, x.loc);
                    into.sets.push_back(&x);
                } else if constexpr (std::same_as<T, ast::MacroDecl>) {
                    declare(into, x.name, x.loc);
                    into.macros.push_back(&x);
                } else if constexpr (std::same_as<T, ast::ChainDecl>) {
                    if (x.name)
                        declare(into, *x.name, x.loc);
                    into.chains.push_back(&x);
                } else if constexpr (std::same_as<T, ast::RouteStmt>) {
                    root_rt_.routes.push_back(&x); // seul le niveau fichier en contient ici
                } else if constexpr (std::same_as<T, ast::UnrouteStmt>) {
                    // filtré par le parseur hors routeset
                } else if constexpr (std::same_as<T, ast::RulesetDecl>) {
                    if (x.name == root_name) {
                        d_.error(x.loc, Code::ReservedName, std::format("« {} » est réservé au ruleset implicite du fichier", root_name));
                        return;
                    }
                    if (rulesets_.contains(x.name)) {
                        d_.error(x.loc, Code::DuplicateIdentifier, std::format("ruleset « {} » déjà déclaré", x.name));
                        return;
                    }
                    auto rs = std::make_unique<Ruleset>();
                    rs->name = x.name;
                    rs->loc = x.loc;
                    rs->parents = x.extends;
                    // Les rulesets imbriqués partagent l'espace de noms global.
                    collect(x.items, *rs);
                    rulesets_h_.add(rs.get());
                    rulesets_.emplace(x.name, std::move(rs));
                } else if constexpr (std::same_as<T, ast::RoutesetDecl>) {
                    if (x.name == root_name) {
                        d_.error(x.loc, Code::ReservedName, std::format("« {} » est réservé au routeset implicite du fichier", root_name));
                        return;
                    }
                    if (routesets_.contains(x.name)) {
                        d_.error(x.loc, Code::DuplicateIdentifier, std::format("routeset « {} » déjà déclaré", x.name));
                        return;
                    }
                    auto rs = std::make_unique<Routeset>();
                    rs->name = x.name;
                    rs->loc = x.loc;
                    rs->parents = x.extends;
                    rs->on = x.on;
                    rs->via = x.via;
                    for (const auto& ri : x.items) {
                        if (const auto* r = std::get_if<ast::RouteStmt>(&ri))
                            rs->routes.push_back(r);
                        else if (const auto* u = std::get_if<ast::UnrouteStmt>(&ri))
                            rs->unroutes.push_back(u);
                    }
                    routesets_h_.add(rs.get());
                    routesets_.emplace(x.name, std::move(rs));
                }
            },
            static_cast<const ast::Item::variant&>(item));
    }
}

// --- Noms ------------------------------------------------------------------------------

// Table effective d'un module : parents fusionnés (conflits signalés), puis
// déclarations propres (override).
const Table& Resolver::table(const std::string& module) {
    if (const auto it = tables_.find(module); it != tables_.end())
        return it->second;
    tables_[module] = {}; // garde contre les cycles déjà signalés
    const auto& m = *rulesets_h_.find(module);
    Table t;
    std::set<std::string> own;
    for (const auto* s : m.sets)
        own.insert(s->name);
    for (const auto* x : m.macros)
        own.insert(x->name);

    for (const auto& p : m.parents) {
        if (!rulesets_h_.find(p.name) || p.name == module)
            continue;
        for (const auto& [name, decl] : table(p.name)) {
            const auto [it, inserted] = t.try_emplace(name, decl);
            if (inserted || it->second == decl || own.contains(name))
                continue;
            bool same = false;
            if (decl.set && it->second.set) {
                const auto& a = compile_set(*decl.set, decl.owner).set;
                const auto& b = compile_set(*it->second.set, it->second.owner).set;
                same = a.dynamic == b.dynamic && a.cidrs == b.cidrs && a.ports == b.ports;
            }
            if (!same)
                d_.error(m.loc, Code::RulesetConflict,
                         std::format("« {} » est défini différemment par les parents « {} » et « {} » de « {} » : "
                                     "redéfinissez-le dans « {} »",
                                     name, it->second.owner, decl.owner, module, module));
        }
    }
    for (const auto* s : m.sets)
        t.insert_or_assign(s->name, Decl{.set = s, .owner = module});
    for (const auto* x : m.macros)
        t.insert_or_assign(x->name, Decl{.macro = x, .owner = module});
    return tables_[module] = std::move(t);
}

const Decl* Resolver::lookup(std::string_view name) const {
    // Routes : scope fichier uniquement (3.11) ; règles : scope de la racine,
    // puis scope fichier.
    if (!routes_mode_) {
        const auto& t = tables_.at(root_);
        if (const auto it = t.find(name); it != t.end())
            return &it->second;
    }
    const auto& f = tables_.at(std::string(root_name));
    if (const auto it = f.find(name); it != f.end())
        return &it->second;
    return nullptr;
}

void Resolver::check_order(const Decl& d, const std::string& use_module, std::uint64_t use_seq,
                           const SourceLoc& use_loc, std::string_view what) {
    const bool same_scope = d.owner == use_module || d.owner == root_name;
    if (same_scope && d.seq() > use_seq)
        d_.error(use_loc, what == "set" ? Code::SetDeclaredAfterUse : Code::MacroDeclaredAfterUse,
                 std::format("{} « {} » utilisé avant sa déclaration ({})", what,
                             d.set ? d.set->name : d.macro->name, d.loc().to_string()));
}

// --- Sets ----------------------------------------------------------------------------------

const Resolver::CompiledSet& Resolver::compile_set(const ast::SetDecl& s, const std::string& owner) {
    if (const auto it = compiled_sets_.find(&s); it != compiled_sets_.end())
        return it->second;
    CompiledSet out;
    out.set.name = s.name;
    out.set.dynamic = s.dynamic;
    out.set.scope = owner;
    out.set.loc = s.loc;
    if (!s.elems.empty()) {
        out.kind_known = true;
        const auto& first = s.elems.front().value;
        out.set.kind = (std::holds_alternative<ast::CidrLit>(first) || std::holds_alternative<ast::DomainLit>(first))
                           ? ir::SetKind::Cidr
                           : ir::SetKind::Port;
    }
    for (const auto& e : s.elems) {
        const bool is_addr =
            std::holds_alternative<ast::CidrLit>(e.value) || std::holds_alternative<ast::DomainLit>(e.value);
        if (is_addr != (out.set.kind == ir::SetKind::Cidr)) {
            d_.error(e.loc, Code::SetIncoherent,
                     std::format("set « {} » non homogène : le premier élément fixe le type ({})", s.name,
                                 out.set.kind == ir::SetKind::Cidr ? "CIDR" : "ports"));
            continue;
        }
        if (const auto* c = std::get_if<ast::CidrLit>(&e.value)) {
            out.set.cidrs.push_back(c->value);
            continue;
        }
        if (const auto* dom = std::get_if<ast::DomainLit>(&e.value)) {
            if (!fw::daemon::is_valid_domain(dom->host)) {
                d_.error(e.loc, Code::InvalidCidr, std::format("invalid domain name: '{}'", dom->host));
                continue;
            }
            out.set.dynamic = true;
            out.set.domains.push_back(fw::daemon::normalize_domain(dom->host));
            continue;
        }
        ast::Range r = std::holds_alternative<ast::Number>(e.value)
                           ? ast::Range{std::get<ast::Number>(e.value).value, std::get<ast::Number>(e.value).value}
                           : std::get<ast::Range>(e.value);
        if (r.hi > 65535) {
            d_.error(e.loc, Code::InvalidPort, std::format("port hors limites : {}", r.hi));
            continue;
        }
        out.set.ports.push_back({static_cast<std::uint16_t>(r.lo), static_cast<std::uint16_t>(r.hi)});
    }
    std::ranges::sort(out.set.cidrs);
    out.set.cidrs.erase(std::ranges::unique(out.set.cidrs).begin(), out.set.cidrs.end());
    std::ranges::sort(out.set.ports);
    out.set.ports.erase(std::ranges::unique(out.set.ports).begin(), out.set.ports.end());
    std::ranges::sort(out.set.domains);
    out.set.domains.erase(std::ranges::unique(out.set.domains).begin(), out.set.domains.end());
    if (out.set.size() > max_set_size)
        d_.error(s.loc, Code::SetTooLarge,
                 std::format("set « {} » : {} éléments (max {})", s.name, out.set.size(), max_set_size));
    return compiled_sets_[&s] = std::move(out);
}

std::optional<ir::SetRef> Resolver::use_set(std::string_view name, ir::SetKind kind, const Expanded& ctx,
                                            const SourceLoc& loc) {
    const auto* d = lookup(name);
    if (!d || !d->set) {
        std::vector<std::string> known;
        const auto collect_sets = [&](const Table& t) {
            for (const auto& [n, x] : t)
                if (x.set)
                    known.push_back(n);
        };
        if (!routes_mode_)
            collect_sets(tables_.at(root_));
        collect_sets(tables_.at(std::string(root_name)));
        const auto best = closest_match(name, known);
        d_.error(loc, Code::SetUnknown,
                 d ? std::format("« {} » est une macro, pas un set", name) : std::format("set inconnu « {} »", name),
                 best.empty() ? std::string() : did_you_mean(name, best));
        return std::nullopt;
    }
    check_order(*d, ctx.module, ctx.seq, loc, "set");
    const auto& cs = compile_set(*d->set, d->owner);
    if (cs.kind_known && cs.set.kind != kind) {
        d_.error(loc, Code::SetKindMismatch,
                 std::format("set « {} » de {} utilisé comme {}", name,
                             cs.set.kind == ir::SetKind::Cidr ? "CIDR" : "ports",
                             kind == ir::SetKind::Cidr ? "adresse" : "port"));
        return std::nullopt;
    }
    auto [it, inserted] = used_sets_.try_emplace(cs.set.name, cs.set);
    if (inserted) {
        it->second.kind = kind;
    } else if (it->second.kind != kind) {
        d_.error(loc, Code::SetKindMismatch, std::format("set vide « {} » utilisé à la fois comme adresse et comme port", name));
        return std::nullopt;
    }
    if (cs.set.size() == 0 && cs.set.domains.empty())
        d_.warning(loc, Code::WarnEmptySet, std::format("set vide « {} » référencé : ce matcher ne matche jamais", name));
    return ir::SetRef{cs.set.name};
}

// --- Expansion des macros --------------------------------------------------------------

void Resolver::expand(const std::vector<ast::ChainStmt>& body, const std::string& module, ModChain& out) {
    for (const auto& st : body) {
        if (const auto* r = std::get_if<ast::RuleStmt>(&st)) {
            out.rules.push_back({.stmt = r, .loc = r->loc, .seq = r->seq, .module = module});
        } else if (const auto* p = std::get_if<ast::PolicyStmt>(&st)) {
            if (out.policy)
                d_.error(p->loc, Code::PolicyDuplicate,
                         std::format("policy déjà déclarée dans cette chaîne ({})", out.policy->loc.to_string()));
            else
                out.policy = p;
        } else if (const auto* u = std::get_if<ast::UnruleStmt>(&st)) {
            out.unrules.push_back(u);
        } else if (const auto* m = std::get_if<ast::MasqueradeStmt>(&st)) {
            // NAT (10.2) : `masquerade` et `snat` mutuellement exclusifs.
            if (out.masquerade || out.snat)
                d_.error(m->loc, Code::NatConflict,
                         "'masquerade' et 'snat' sont exclusifs : une chaîne porte au plus une clause NAT (10.2)");
            else
                out.masquerade = m;
        } else if (const auto* s = std::get_if<ast::SnatStmt>(&st)) {
            if (out.masquerade || out.snat)
                d_.error(s->loc, Code::NatConflict,
                         "'masquerade' et 'snat' sont exclusifs : une chaîne porte au plus une clause NAT (10.2)");
            else
                out.snat = s;
        } else if (const auto* m = std::get_if<ast::MacroUse>(&st)) {
            std::vector<std::string> stack;
            expand_use(*m, nullptr, m->loc, m->seq, module, stack, out.rules);
        }
    }
}

void Resolver::expand_use(const ast::MacroUse& u, const std::shared_ptr<const Env>& env, const SourceLoc& use_loc,
                          std::uint64_t use_seq, const std::string& module, std::vector<std::string>& stack,
                          std::vector<Expanded>& out) {
    const auto* d = lookup(u.name);
    if (!d || !d->macro) {
        std::vector<std::string> known;
        for (const auto& [n, x] : tables_.at(root_))
            if (x.macro)
                known.push_back(n);
        const auto best = closest_match(u.name, known);
        d_.error(u.loc, Code::MacroUnknown,
                 d ? std::format("« {} » est un set, pas une macro", u.name) : std::format("macro inconnue « {} »", u.name),
                 best.empty() ? std::string() : did_you_mean(u.name, best));
        return;
    }
    // Usage de premier niveau uniquement : l'ordre dans un corps de macro est
    // celui de la macro englobante, déjà vérifié.
    if (!env)
        check_order(*d, module, use_seq, u.loc, "macro");
    const auto& m = *d->macro;
    if (std::ranges::contains(stack, m.name)) {
        std::string path;
        for (const auto& x : stack)
            path += x + " → ";
        d_.error(u.loc, Code::MacroRecursion, std::format("récursion de macro : {}{}", path, m.name));
        return;
    }
    if (stack.size() >= max_macro_depth) {
        d_.error(u.loc, Code::MacroDepth, std::format("profondeur d'expansion de macro > {}", max_macro_depth));
        return;
    }
    if (u.args.size() != m.params.size()) {
        d_.error(u.loc, Code::MacroArity,
                 std::format("macro « {} » : {} argument(s) attendu(s), {} fourni(s)", m.name, m.params.size(), u.args.size()));
        return;
    }
    auto next = std::make_shared<Env>();
    for (std::size_t i = 0; i < u.args.size(); ++i) {
        auto a = u.args[i];
        // Un identifiant passé dans un corps de macro doit être un paramètre
        // de la macro englobante : il est substitué par sa valeur.
        if (const auto* id = std::get_if<ast::IdentRef>(&a.value); id && env) {
            const auto it = env->find(id->name);
            // Un nom de protocole est une constante, pas une référence.
            if (it == env->end() && proto::by_name(id->name)) {
                next->emplace(m.params[i], std::move(a));
                continue;
            }
            if (it == env->end()) {
                d_.error(a.loc, Code::MacroFreeReference,
                         std::format("référence libre « {} » dans le corps d'une macro : passez-la en paramètre", id->name));
                return;
            }
            a.value = it->second.value;
        }
        next->emplace(m.params[i], std::move(a));
    }
    stack.push_back(m.name);
    for (const auto& st : m.body) {
        if (const auto* r = std::get_if<ast::RuleStmt>(&st))
            out.push_back({.stmt = r, .env = next, .loc = use_loc, .seq = use_seq, .module = module});
        else if (const auto* inner = std::get_if<ast::MacroUse>(&st))
            expand_use(*inner, next, use_loc, use_seq, module, stack, out);
    }
    stack.pop_back();
}

// --- Expressions → DNF ---------------------------------------------------------------------

const ast::Arg* Resolver::bound(const Expanded& ctx, const std::string& name) const {
    if (!ctx.env)
        return nullptr;
    const auto it = ctx.env->find(name);
    return it == ctx.env->end() ? nullptr : &it->second;
}

void Resolver::bad_arg(const ast::Arg& a, std::string_view param, std::string_view expected, const SourceLoc& loc) {
    d_.error(loc, Code::MacroBadArgument,
             std::format("argument de « {} » incompatible ({}) : {} attendu", param, a.loc.to_string(), expected));
}

std::optional<ir::Match> Resolver::conj(const ast::Conj& c, const Expanded& ctx, bool route) {
    ir::Match m;
    bool ok = true;
    // `icmp type …` : temporaires du post-contrôle (le TYPE peut être un nom
    // résolable seulement une fois le protocole de la conjonction connu).
    bool icmp_seen = false;
    std::string icmp_name;
    std::uint8_t icmp_num = 0;
    std::uint8_t icmp_code = 0xFF;
    bool icmp_negated = false;
    const auto dup = [&](bool present, const ast::Term& t, std::string_view what) {
        if (present) {
            d_.error(t.loc, Code::DuplicateMatcher,
                     std::format("matcher '{}' répété dans une même conjonction : séparez avec 'or' ou en plusieurs règles", what));
            ok = false;
        }
        return !present;
    };
    // Un identifiant dans un corps de macro qui n'est pas un paramètre est une
    // référence libre (3.4) : les sets passent par les paramètres.
    const auto free_ref = [&](const std::string& name, const SourceLoc& loc) {
        if (ctx.env && !bound(ctx, name)) {
            d_.error(loc, Code::MacroFreeReference,
                     std::format("référence libre « {} » dans le corps d'une macro : passez-la en paramètre", name));
            return true;
        }
        return false;
    };

    for (const auto& t : c) {
        const auto loc = ctx.env ? ctx.loc : t.loc;
        std::visit(
            [&]<typename T>(const T& x) {
                if constexpr (std::same_as<T, ast::MAddr>) {
                    auto& slot = x.to ? m.to : m.from;
                    if (!dup(slot.has_value(), t, x.to ? "to" : "from"))
                        return;
                    std::optional<ir::AddrSpec> spec;
                    const auto from_ident = [&](const std::string& name) {
                        if (const auto* a = bound(ctx, name)) {
                            if (const auto* cl = std::get_if<ast::CidrLit>(&a->value))
                                spec = std::vector{cl->value};
                            else if (const auto* id = std::get_if<ast::IdentRef>(&a->value)) {
                                if (auto r = use_set(id->name, ir::SetKind::Cidr, ctx, a->loc))
                                    spec = std::move(*r);
                            } else
                                bad_arg(*a, name, "CIDR ou set", loc);
                        } else if (!free_ref(name, t.loc)) {
                            if (auto r = use_set(name, ir::SetKind::Cidr, ctx, t.loc))
                                spec = std::move(*r);
                        }
                    };
                    std::visit(
                        [&]<typename S>(const S& s) {
                            if constexpr (std::same_as<S, ast::AnyAddr>)
                                spec = std::vector{*net::Cidr::parse("0.0.0.0/0"), *net::Cidr::parse("::/0")};
                            else if constexpr (std::same_as<S, ast::CidrLit>)
                                spec = std::vector{s.value};
                            else if constexpr (std::same_as<S, ast::DomainLit>) {
                                if (!fw::daemon::is_valid_domain(s.host)) {
                                    d_.error(t.loc, Code::InvalidCidr,
                                             std::format("invalid domain name: '{}'", s.host));
                                } else {
                                    const auto host = fw::daemon::normalize_domain(s.host);
                                    const auto sname = std::format("__domain_{}", host);
                                    auto [it, inserted] = used_sets_.try_emplace(sname);
                                    if (inserted) {
                                        it->second.name = sname;
                                        it->second.kind = ir::SetKind::Cidr;
                                        it->second.dynamic = true;
                                        it->second.domains.push_back(host);
                                        it->second.scope = ctx.module;
                                        it->second.loc = t.loc;
                                    }
                                    spec = ir::SetRef{sname};
                                }
                            } else
                                from_ident(s.name);
                        },
                        x.spec);
                    if (spec)
                        slot = ir::Cond<ir::AddrSpec>{std::move(*spec), t.negated};
                    else
                        ok = false;
                } else if constexpr (std::same_as<T, ast::MProto>) {
                    if (!dup(m.proto.has_value(), t, "proto"))
                        return;
                    std::optional<std::uint8_t> num;
                    const auto by_name = [&](const std::string& name, const SourceLoc& l) {
                        if (const auto n = proto::by_name(name)) {
                            num = *n;
                            return;
                        }
                        const auto best = closest_match(name, proto::table | std::views::transform(&proto::Entry::name));
                        d_.error(l, Code::InvalidProto, std::format("protocole ou matcher inconnu « {} »", name),
                                 best.empty() ? std::string() : did_you_mean(name, best));
                    };
                    if (const auto* n = std::get_if<ast::Number>(&x.spec)) {
                        num = static_cast<std::uint8_t>(n->value);
                    } else {
                        const auto& name = std::get<ast::IdentRef>(x.spec).name;
                        if (const auto* a = bound(ctx, name)) {
                            if (const auto* an = std::get_if<ast::Number>(&a->value); an && an->value <= 255)
                                num = static_cast<std::uint8_t>(an->value);
                            else if (const auto* id = std::get_if<ast::IdentRef>(&a->value))
                                by_name(id->name, a->loc);
                            else
                                bad_arg(*a, name, "protocole (nom ou numéro)", loc);
                        } else {
                            by_name(name, t.loc);
                        }
                    }
                    if (num)
                        m.proto = ir::Cond<std::uint8_t>{*num, t.negated};
                    else
                        ok = false;
                } else if constexpr (std::same_as<T, ast::MPort>) {
                    auto& slot = x.source ? m.sport : m.dport;
                    if (!dup(slot.has_value(), t, x.source ? "sport" : "dport"))
                        return;
                    std::optional<ir::PortSpec> spec;
                    const auto range = [&](std::uint64_t lo, std::uint64_t hi, const SourceLoc& l) {
                        if (hi > 65535) {
                            d_.error(l, Code::InvalidPort, std::format("port hors limites : {}", hi));
                            return;
                        }
                        spec = std::vector{ir::PortRange{static_cast<std::uint16_t>(lo), static_cast<std::uint16_t>(hi)}};
                    };
                    std::visit(
                        [&]<typename S>(const S& s) {
                            if constexpr (std::same_as<S, ast::Number>) {
                                range(s.value, s.value, t.loc);
                            } else if constexpr (std::same_as<S, ast::Range>) {
                                range(s.lo, s.hi, t.loc);
                            } else if constexpr (std::same_as<S, std::vector<std::uint16_t>>) {
                                std::vector<ir::PortRange> v;
                                for (const auto p : s)
                                    v.push_back({p, p});
                                std::ranges::sort(v);
                                v.erase(std::ranges::unique(v).begin(), v.end());
                                spec = std::move(v);
                            } else if (const auto* a = bound(ctx, s.name)) {
                                if (const auto* n = std::get_if<ast::Number>(&a->value))
                                    range(n->value, n->value, a->loc);
                                else if (const auto* r = std::get_if<ast::Range>(&a->value))
                                    range(r->lo, r->hi, a->loc);
                                else if (const auto* id = std::get_if<ast::IdentRef>(&a->value)) {
                                    if (auto ref = use_set(id->name, ir::SetKind::Port, ctx, a->loc))
                                        spec = std::move(*ref);
                                } else
                                    bad_arg(*a, s.name, "port, plage ou set", loc);
                            } else if (!free_ref(s.name, t.loc)) {
                                if (auto ref = use_set(s.name, ir::SetKind::Port, ctx, t.loc))
                                    spec = std::move(*ref);
                            }
                        },
                        x.spec);
                    if (spec)
                        slot = ir::Cond<ir::PortSpec>{std::move(*spec), t.negated};
                    else
                        ok = false;
                } else if constexpr (std::same_as<T, ast::MVlan>) {
                    // vlan/cvlan : mêmes specs que les ports, bornées à 4094,
                    // set de kind Port (bitmap 12 bits réutilisé).
                    auto& slot = x.cvlan ? m.cvlan : m.vlan;
                    const char* kw = x.cvlan ? "cvlan" : "vlan";
                    if (!dup(slot.has_value(), t, kw))
                        return;
                    std::optional<ir::PortSpec> spec;
                    const auto range = [&](std::uint64_t lo, std::uint64_t hi, const SourceLoc& l) {
                        if (hi > 4094) {
                            d_.error(l, Code::InvalidPort, std::format("VLAN id hors limites (0..4094) : {}", hi));
                            return;
                        }
                        spec = std::vector{ir::PortRange{static_cast<std::uint16_t>(lo), static_cast<std::uint16_t>(hi)}};
                    };
                    const auto use_vlan_set = [&](std::string_view name, const SourceLoc& l) {
                        if (auto ref = use_set(name, ir::SetKind::Port, ctx, l)) {
                            const auto it = used_sets_.find(ref->name);
                            if (it != used_sets_.end() && it->second.dynamic) {
                                d_.error(l, Code::SetKindMismatch,
                                         std::format("dynamic set '{}' cannot be used in '{}' matcher (static port sets only)",
                                                     name, kw));
                                return;
                            }
                            if (it != used_sets_.end()) {
                                for (const auto& pr : it->second.ports) {
                                    if (pr.hi > 4094) {
                                        d_.error(l, Code::InvalidPort,
                                                 std::format("set '{}' contains VLAN id out of range (0..4094): {}",
                                                             name, pr.hi));
                                        return;
                                    }
                                }
                            }
                            spec = std::move(*ref);
                        }
                    };
                    std::visit(
                        [&]<typename S>(const S& s) {
                            if constexpr (std::same_as<S, ast::Number>) {
                                range(s.value, s.value, t.loc);
                            } else if constexpr (std::same_as<S, ast::Range>) {
                                range(s.lo, s.hi, t.loc);
                            } else if constexpr (std::same_as<S, std::vector<std::uint16_t>>) {
                                std::vector<ir::PortRange> v;
                                for (const auto p : s) {
                                    if (p > 4094) {
                                        d_.error(t.loc, Code::InvalidPort,
                                                 std::format("VLAN id out of range (0..4094): {}", p));
                                        return;
                                    }
                                    v.push_back({p, p});
                                }
                                std::ranges::sort(v);
                                v.erase(std::ranges::unique(v).begin(), v.end());
                                spec = std::move(v);
                            } else if (const auto* a = bound(ctx, s.name)) {
                                if (const auto* n = std::get_if<ast::Number>(&a->value))
                                    range(n->value, n->value, a->loc);
                                else if (const auto* r = std::get_if<ast::Range>(&a->value))
                                    range(r->lo, r->hi, a->loc);
                                else if (const auto* id = std::get_if<ast::IdentRef>(&a->value))
                                    use_vlan_set(id->name, a->loc);
                                else
                                    bad_arg(*a, s.name, "VLAN, range, or set", loc);
                            } else if (!free_ref(s.name, t.loc)) {
                                use_vlan_set(s.name, t.loc);
                            }
                        },
                        x.spec);
                    if (spec)
                        slot = ir::Cond<ir::PortSpec>{std::move(*spec), t.negated};
                    else
                        ok = false;
                } else if constexpr (std::same_as<T, ast::MState>) {
                    if (dup(m.state.has_value(), t, "state"))
                        m.state = ir::Cond<std::uint32_t>{x.mask, t.negated};
                } else if constexpr (std::same_as<T, ast::MConns>) {
                    if (route) {
                        d_.error(t.loc, Code::RouteForbiddenMatcher, "matcher 'conns' interdit dans une route (3.11)");
                        ok = false;
                    } else if (!opts_.flows_available) {
                        d_.error(t.loc, Code::ConnsUnavailable,
                                 "'conns' exige les tables de flows (D1-a), indisponibles sur ce système");
                        ok = false;
                    } else if (dup(m.conns.has_value(), t, "conns")) {
                        m.conns = ir::Cond<ir::Rate>{x.rate, t.negated};
                    }
                } else if constexpr (std::same_as<T, ast::MLen>) {
                    if (dup(m.len.has_value(), t, "len"))
                        m.len = ir::Cond<ir::LenRange>{x.range, t.negated};
                } else if constexpr (std::same_as<T, ast::MFlags>) {
                    if (route) {
                        d_.error(t.loc, Code::RouteForbiddenMatcher, "matcher 'flags' interdit dans une route (3.11)");
                        ok = false;
                    } else if (dup(m.tcp_flags.has_value(), t, "flags")) {
                        std::uint8_t mask = 0;
                        for (const auto& name : x.names) {
                            std::uint8_t bit = 0;
                            static constexpr std::array<std::pair<std::string_view, std::uint8_t>, 8> flag_names{{
                                {"fin", 0x01}, {"syn", 0x02}, {"rst", 0x04}, {"psh", 0x08},
                                {"ack", 0x10}, {"urg", 0x20}, {"ece", 0x40}, {"cwr", 0x80},
                            }};
                            for (const auto& [n, b] : flag_names)
                                if (name == n)
                                    bit = b;
                            if (!bit) {
                                d_.error(t.loc, Code::InvalidProto, std::format("flag tcp inconnu « {} »", name),
                                         "fin, syn, rst, psh, ack, urg, ece ou cwr");
                                ok = false;
                                continue;
                            }
                            mask |= bit;
                        }
                        if (ok)
                            m.tcp_flags = ir::Cond<ir::TcpFlags>{ir::TcpFlags{mask, mask}, t.negated};
                    }
                } else if constexpr (std::same_as<T, ast::MIcmp>) {
                    if (route) {
                        d_.error(t.loc, Code::RouteForbiddenMatcher, "matcher 'type' interdit dans une route (3.11)");
                        ok = false;
                    } else {
                        // Le type est résolu au post-contrôle : la famille
                        // (icmp ou icmpv6) peut apparaître plus loin dans la
                        // même conjonction.
                        if (icmp_seen) {
                            d_.error(t.loc, Code::DuplicateMatcher,
                                     "matcher 'type' répété dans une même conjonction : séparez avec 'or'");
                            ok = false;
                        }
                        icmp_seen = true;
                        std::visit(
                            [&]<typename V>(const V& v) {
                                if constexpr (std::same_as<V, ast::Number>) {
                                    if (v.value > 255) {
                                        d_.error(t.loc, Code::InvalidNumber,
                                                 std::format("type ICMP hors limites : {}", v.value));
                                        ok = false;
                                    } else
                                        icmp_num = static_cast<std::uint8_t>(v.value);
                                } else
                                    icmp_name = v;
                            },
                            x.type);
                        if (x.code) {
                            if (*x.code > 255) {
                                d_.error(t.loc, Code::InvalidNumber,
                                         std::format("code ICMP hors limites : {}", *x.code));
                                ok = false;
                            } else
                                icmp_code = static_cast<std::uint8_t>(*x.code);
                        }
                        icmp_negated = t.negated;
                    }
                } else if constexpr (std::same_as<T, ast::MFrag>) {
                    if (route) {
                        d_.error(t.loc, Code::RouteForbiddenMatcher, "matcher 'fragment' interdit dans une route (3.11)");
                        ok = false;
                    } else if (dup(m.frag.has_value(), t, "fragment"))
                        m.frag = ir::Cond<std::uint8_t>{1, t.negated};
                }
            },
            t.m);
    }

    // dport/sport exigent un protocole à ports, positif, dans la conjonction.
    if ((m.dport || m.sport) && ok) {
        const auto& first = c.front();
        const auto loc = ctx.env ? ctx.loc : first.loc;
        if (!m.proto || m.proto->negated) {
            d_.error(loc, Code::PortWithoutProto,
                     "dport/sport/port exigent un protocole à ports (tcp, udp, sctp, dccp) dans la même conjonction");
            ok = false;
        } else if (!proto::has_ports(m.proto->value)) {
            d_.error(loc, Code::PortWithoutProto,
                     std::format("le protocole « {} » n'a pas de ports : dport/sport/port interdits",
                                 proto::name_of(m.proto->value).value_or("?")));
            ok = false;
        }
    }
    // `tcp flags …` exige tcp (6) dans la même conjonction.
    if (m.tcp_flags && ok) {
        const auto& first = c.front();
        const auto loc = ctx.env ? ctx.loc : first.loc;
        if (!m.proto || m.proto->negated) {
            d_.error(loc, Code::FlagsWithoutTcp,
                     "'flags' exige le protocole tcp dans la même conjonction");
            ok = false;
        } else if (m.proto->value != 6) {
            d_.error(loc, Code::FlagsWithoutTcp,
                     std::format("'flags' exige tcp, pas « {} »", proto::name_of(m.proto->value).value_or("?")));
            ok = false;
        }
    }
    // `icmp type …` exige icmp (1) ou icmpv6 (58) ; les noms usuels résolus ici
    // (famille connue une fois le protocole lu).
    if (icmp_seen && ok) {
        const auto& first = c.front();
        const auto loc = ctx.env ? ctx.loc : first.loc;
        const auto is_icmp_num = [](std::uint8_t p) { return p == 1 || p == 58; };
        if (!m.proto || m.proto->negated || !is_icmp_num(m.proto->value)) {
            d_.error(loc, Code::TypeWithoutIcmp,
                     "'type' exige le protocole icmp (IPv4) ou icmpv6 dans la même conjonction");
            ok = false;
        } else if (!icmp_name.empty()) {
            // Tables de noms usuels (RFC 792/4443/4890) ; pour ICMPv6 les types
            // ND/RA — utiles au zero-trust (M3).
            static constexpr std::array<std::pair<std::string_view, std::uint8_t>, 7> v4_names{{
                {"echo-reply", 0},     {"dest-unreachable", 3}, {"source-quench", 4}, {"redirect", 5},
                {"echo-request", 8}, {"time-exceeded", 11}, {"param-problem", 12},
            }};
            static constexpr std::array<std::pair<std::string_view, std::uint8_t>, 10> v6_names{{
                {"dest-unreachable", 1}, {"packet-too-big", 2}, {"time-exceeded", 3}, {"param-problem", 4},
                {"echo-request", 128}, {"echo-reply", 129},
                {"router-solicitation", 133}, {"router-advertisement", 134}, {"nd-ns", 135}, {"nd-na", 136},
            }};
            // Types de tableaux distincts (7 vs 10 entrées) : pont via span dynamique.
            const std::span<const std::pair<std::string_view, std::uint8_t>> table =
                m.proto->value == 1 ? std::span<const std::pair<std::string_view, std::uint8_t>>{v4_names}
                                    : std::span<const std::pair<std::string_view, std::uint8_t>>{v6_names};
            const auto it = std::ranges::find(table, icmp_name, &std::pair<std::string_view, std::uint8_t>::first);
            if (it == table.end()) {
                d_.error(loc, Code::TypeWithoutIcmp, std::format("type ICMP inconnu « {} »", icmp_name));
                ok = false;
            } else
                icmp_num = it->second;
        }
    }
    if (ok && icmp_seen)
        m.icmp = ir::Cond<ir::IcmpType>{ir::IcmpType{icmp_num, icmp_code}, icmp_negated};
    if (!ok)
        return std::nullopt;
    return m;
}

std::optional<std::vector<ir::Match>> Resolver::dnf(const ast::Expr& e, const Expanded& ctx, bool route) {
    if (e.size() > max_dnf) {
        d_.error(ctx.loc, Code::DnfOverflow,
                 std::format("{} conjonctions (max {}) : découpez en plusieurs règles ou passez en Luau", e.size(), max_dnf));
        return std::nullopt;
    }
    std::vector<ir::Match> out;
    bool ok = true;
    for (const auto& c : e) {
        if (auto m = conj(c, ctx, route))
            out.push_back(std::move(*m));
        else
            ok = false;
    }
    if (!ok)
        return std::nullopt;
    return out;
}

// --- Chaînes ---------------------------------------------------------------------------------

std::optional<ir::Policy> Resolver::effective_policy(const std::string& module, const ChainKey& key) {
    const auto mk = std::pair{module, key};
    if (const auto it = policies_.find(mk); it != policies_.end())
        return it->second;
    policies_[mk] = std::nullopt; // garde de cycle
    std::optional<ir::Policy> out;
    if (const auto it = modchains_.find(mk); it != modchains_.end() && it->second.policy) {
        const auto& p = *it->second.policy;
        out = ir::Policy{p.verdict, p.mods.value, module, p.loc};
    } else {
        const auto* m = rulesets_h_.find(module);
        std::optional<ir::Policy> found;
        for (const auto& parent : m->parents) {
            if (!rulesets_h_.find(parent.name))
                continue;
            const auto pp = effective_policy(parent.name, key);
            if (!pp)
                continue;
            if (!found) {
                found = pp;
            } else if (found->verdict != pp->verdict || found->mods != pp->mods) {
                d_.error(m->loc, Code::PolicyConflict,
                         std::format("policies divergentes héritées de « {} » ({}) et « {} » ({}) pour {} : "
                                     "déclarez la policy dans « {} »",
                                     found->ruleset, ir::to_string(found->verdict), pp->ruleset,
                                     ir::to_string(pp->verdict),
                                     key.second.empty() ? std::string(ir::to_string(key.first))
                                                        : std::format("{} on \"{}\"", ir::to_string(key.first), key.second),
                                     module));
                break;
            }
        }
        out = found;
    }
    return policies_[mk] = out;
}

void Resolver::build_chains(ir::Config& cfg) {
    // 1. Chaînes de chaque module compilé, par clé (hook, iface).
    std::set<ChainKey> keys;
    for (const auto& mod : lin_) {
        const auto& m = *rulesets_h_.find(mod);
        for (const auto* c : m.chains) {
            ModChain base{.decl = c};
            expand(c->body, mod, base);
            const auto add_key = [&](const std::string& iface, const SourceLoc& loc) {
                const ChainKey key{c->hook, iface};
                const auto [it, inserted] = modchains_.try_emplace({mod, key}, base);
                if (!inserted)
                    d_.error(loc, Code::ChainSiblingConflict,
                             std::format("{} {} déjà couvert par une chaîne de « {} » ({})", ir::to_string(c->hook),
                                         iface.empty() ? std::string("(toutes interfaces)") : std::format("on \"{}\"", iface),
                                         mod, it->second.decl->loc.to_string()));
                keys.insert(key);
            };
            if (c->ifaces.empty())
                add_key("", c->loc);
            for (const auto& i : c->ifaces)
                add_key(i.name, i.loc);
        }
    }

    // 2. Fusion par clé : enfant d'abord, puis ancêtres (ordre de linéarisation).
    std::uint32_t next_id = 1;
    for (const auto& key : keys) {
        static const ModChain none;
        const auto chain_of = [&](const std::string& mod) -> const ModChain& {
            const auto it = modchains_.find({mod, key});
            return it == modchains_.end() ? none : it->second;
        };
        const auto derived = std::ranges::find_if(lin_, [&](const std::string& mod) { return modchains_.contains({mod, key}); });
        const ModChain* most_derived = &chain_of(*derived);

        const auto merged = merge_inherited<Ruleset, Expanded>(
            rulesets_h_, lin_, [&](const std::string& mod) { return chain_of(mod).rules; },
            [&](const std::string& mod) { return chain_of(mod).unrules; },
            [](const Expanded& r) { return r.stmt->name; },
            [&](const ast::UnruleStmt& u) {
                d_.error(u.loc, Code::UnruleNoTarget,
                         std::format("unrule « {} » : aucune règle héritée de ce nom dans cette chaîne", u.name));
            });

        ir::Chain ch;
        ch.hook = key.first;
        ch.iface = key.second;
        const auto named = std::ranges::find_if(lin_, [&](const std::string& mod) {
            const auto it = modchains_.find({mod, key});
            return it != modchains_.end() && it->second.decl->name;
        });
        if (named != lin_.end()) {
            ch.named = true;
            ch.name = *modchains_.at({*named, key}).decl->name;
        } else {
            ch.name = key.second.empty() ? std::string(ir::to_string(key.first))
                                         : std::format("{}@{}", ir::to_string(key.first), key.second);
        }
        ch.loc = most_derived->decl->loc;

        if (auto p = effective_policy(root_, key)) {
            ch.policy = std::move(*p);
        } else {
            d_.error(ch.loc, Code::ChainNoPolicy,
                     std::format("chaîne « {} » sans policy (obligatoire, ni déclarée ni héritée)", ch.name));
        }

        // NAT IPv4 (10.2) : clause héritée comme la policy — la déclaration la
        // plus dérivée l'emporte ; changer de nature en cours d'héritage est
        // ambigu et refusé.
        const ast::MasqueradeStmt* masq = nullptr;
        const ast::SnatStmt* snat = nullptr;
        for (const auto& mod : lin_) {
            const auto it = modchains_.find({mod, key});
            if (it == modchains_.end())
                continue;
            const auto& mc = it->second;
            if (!mc.masquerade && !mc.snat)
                continue;
            if (masq || snat) {
                if ((mc.masquerade && masq) || (mc.snat && snat))
                    continue; // même nature : simple héritage
                d_.error(mc.masquerade ? mc.masquerade->loc : mc.snat->loc, Code::NatConflict,
                         std::format("NAT de « {} » en conflit avec la déclaration héritée : "
                                     "'masquerade' et 'snat' sont exclusifs (10.2)", mod));
                break;
            }
            masq = mc.masquerade;
            snat = mc.snat;
        }
        if (masq) {
            if (ch.hook != ir::Hook::Egress)
                d_.error(masq->loc, Code::NatNotEgress,
                         "'masquerade' n'est valide que dans une chaîne egress (10.2)");
            else if (ch.iface.empty())
                d_.error(masq->loc, Code::NatNoInterface,
                         "'masquerade' exige une interface de sortie : l'adresse NAT est celle de "
                         "l'interface de la chaîne, relue au déploiement (10.2)");
            else
                ch.nat = ir::Nat{.kind = ir::NatKind::Masquerade};
        } else if (snat) {
            if (ch.hook != ir::Hook::Egress)
                d_.error(snat->loc, Code::NatNotEgress, "'snat' n'est valide que dans une chaîne egress (10.2)");
            else if (snat->ip.family != net::Family::V4)
                d_.error(snat->loc, Code::NatInvalidAddress,
                         "'snat to' exige une adresse IPv4 (10.2 : NAT IPv4 seulement)");
            else
                ch.nat = ir::Nat{.kind = ir::NatKind::Snat, .address = snat->ip};
        }

        if (merged.size() > max_rules_per_chain)
            d_.error(ch.loc, Code::ChainTooManyRules,
                     std::format("chaîne « {} » : {} règles après fusion (max {})", ch.name, merged.size(), max_rules_per_chain));

        for (std::size_t i = 0; i < merged.size(); ++i) {
            const auto& e = merged[i].item;
            ir::Rule r;
            r.verdict = e.stmt->verdict;
            r.mods = e.stmt->mods.value;
            r.ruleset = e.module;
            r.loc = e.loc;
            if (e.stmt->name) {
                r.name = *e.stmt->name;
            } else {
                r.name = std::format("{}.{}#{}", e.module, ch.name, i + 1);
                r.auto_named = true;
            }
            if (auto d = dnf(e.stmt->expr, e, false))
                r.dnf = std::move(*d);
            r.id = next_id++;

            const auto& mods = e.stmt->mods;
            if (r.verdict != Verdict::Inspect && (mods.value.ttl_s || mods.value.on_miss != Verdict::Drop))
                d_.error(mods.loc, Code::ModifierInvalid, "'ttl' et 'on-miss' ne s'appliquent qu'aux règles inspect");
            // `on-miss` n'a que deux valeurs utiles (allow/drop) ; `reject`
            // était accepté par le parseur puis ramené à drop par le
            // compilateur — refus explicite (pas de no-op silencieux).
            if (r.verdict == Verdict::Inspect && mods.value.on_miss == Verdict::Reject)
                d_.error(mods.loc, Code::ModifierInvalid, "'on-miss' accepte 'allow' ou 'drop', pas 'reject'");
            if (mods.value.reject_kind != ir::RejectKind::Auto && r.verdict != Verdict::Reject)
                d_.error(mods.loc, Code::ModifierInvalid,
                         "'with tcp-reset|icmp-unreachable|icmp-admin-prohibited' ne s'applique qu'au verdict 'reject'");
            if (mods.value.timeout_s) {
                if (r.verdict != Verdict::Allow)
                    d_.error(mods.loc, Code::ModifierInvalid, "'with timeout' only applies to 'allow' rules");
                else if (*mods.value.timeout_s == 0)
                    d_.error(mods.loc, Code::InvalidDuration, "'with timeout' requires a duration >= 1s");
            }
            ch.rules.push_back(std::move(r));
        }
        cfg.chains.push_back(std::move(ch));
    }
    std::ranges::sort(cfg.chains, {}, [](const ir::Chain& c) { return std::tie(c.hook, c.iface); });
    for (const auto& c : cfg.chains)
        chain_warnings(c);
}

void Resolver::chain_warnings(const ir::Chain& c) {
    const auto& p = c.policy;
    if (p.verdict == Verdict::Inspect && !p.mods.limit)
        d_.error(p.loc, Code::PolicyInspectNoLimit,
                 "'policy inspect' exige 'with limit …' : sans plafond, tout le trafic résiduel remonte au démon");
    if (p.verdict != Verdict::Inspect && (p.mods.ttl_s || p.mods.on_miss != Verdict::Drop))
        d_.error(p.loc, Code::ModifierInvalid, "'ttl' et 'on-miss' ne s'appliquent qu'à une policy inspect");
    if (p.verdict == Verdict::Inspect && p.mods.on_miss == Verdict::Reject)
        d_.error(p.loc, Code::ModifierInvalid, "'on-miss' accepte 'allow' ou 'drop', pas 'reject'");
    if (p.mods.reject_kind != ir::RejectKind::Auto && p.verdict != Verdict::Reject)
        d_.error(p.loc, Code::ModifierInvalid, "'reject with …' ne s'applique qu'à une policy reject");
    if (p.mods.timeout_s) {
        if (p.verdict != Verdict::Allow)
            d_.error(p.loc, Code::ModifierInvalid, "'with timeout' only applies to 'policy allow'");
        else if (*p.mods.timeout_s == 0)
            d_.error(p.loc, Code::InvalidDuration, "'with timeout' requires a duration >= 1s");
    }
    if (p.mods.log && !p.mods.limit)
        d_.warning(p.loc, Code::WarnPolicyLogNoLimit, "'policy … with log' sans 'limit' : risque de volume de logs");
    if (p.verdict == Verdict::Inspect && p.mods.on_miss == Verdict::Allow)
        d_.warning(p.loc, Code::WarnOnMissAllow, "'on-miss allow' : fail-open pendant la décision du démon");
    if (c.named && p.verdict != Verdict::Inspect)
        d_.warning(c.loc, Code::WarnUnreferencedChain,
                   std::format("chaîne nommée « {} » jamais référencée (jump/goto : v2)", c.name));

    std::map<std::string_view, const ir::Rule*> names;
    bool unreachable_reported = false;
    const ir::Rule* catch_all = nullptr;
    for (const auto& r : c.rules) {
        if (catch_all && !unreachable_reported) {
            d_.warning(r.loc, Code::WarnUnreachable,
                       std::format("règle « {} » inatteignable : « {} » ({}) matche tout", r.name, catch_all->name,
                                   catch_all->loc.to_string()));
            unreachable_reported = true;
        }
        if (r.verdict != Verdict::Inspect && r.dnf.empty() && !r.mods.limit)
            catch_all = catch_all ? catch_all : &r;
        if (!r.auto_named) {
            if (const auto [it, inserted] = names.try_emplace(r.name, &r); !inserted)
                d_.warning(r.loc, Code::WarnDuplicateRuleName,
                           std::format("nom de règle « {} » en double dans la chaîne « {} » ({}) — le rule_id désambiguïse",
                                       r.name, c.name, it->second->loc.to_string()));
        }
        if (r.mods.limit && r.verdict == Verdict::Allow && c.hook == Hook::Ingress)
            d_.warning(r.loc, Code::WarnLimitOnIngressAllow,
                       std::format("'limit' sur la règle allow « {} » en ingress : au-delà du budget, la règle ne matche plus", r.name));
        if (r.verdict == Verdict::Inspect) {
            if (!r.mods.limit)
                d_.warning(r.loc, Code::WarnInspectNoLimit,
                           std::format("règle inspect « {} » sans 'with limit' : remontées non plafonnées", r.name));
            if (r.mods.on_miss == Verdict::Allow)
                d_.warning(r.loc, Code::WarnOnMissAllow,
                           std::format("règle « {} » : 'on-miss allow' = fail-open pendant la décision du démon", r.name));
        }
    }
}

// --- Routes ----------------------------------------------------------------------------------

void Resolver::build_routes(ir::Config& cfg) {
    routes_mode_ = true;
    std::string root = opts_.root_routeset.empty() ? std::string(root_name) : opts_.root_routeset;
    if (!routesets_h_.find(root)) {
        d_.error({file_.path, 0, 0}, Code::RootNotFound, std::format("--routeset : routeset « {} » introuvable", root));
        return;
    }
    routesets_h_.check(root);
    const auto lin = routesets_h_.linearize(root);
    cfg.root_routeset = root;
    cfg.routesets = lin;

    // via / on effectifs : propre, sinon premier parent (gauche→droite) qui en déclare.
    const auto via = [&](const std::string& n) {
        return routesets_h_.inherited(n, [](const Routeset& m) { return m.via; });
    };
    const auto on = [&](const std::string& n) {
        return routesets_h_
            .inherited(n, [](const Routeset& m) -> std::optional<std::vector<std::string>> {
                if (m.on.empty())
                    return std::nullopt;
                return m.on | std::views::transform(&ast::Iface::name) | std::ranges::to<std::vector>();
            })
            .value_or(std::vector<std::string>{});
    };

    const auto merged = merge_inherited<Routeset, const ast::RouteStmt*>(
        routesets_h_, lin, [&](const std::string& m) { return routesets_h_.find(m)->routes; },
        [&](const std::string& m) { return routesets_h_.find(m)->unroutes; },
        [](const ast::RouteStmt* r) { return r->name; },
        [&](const ast::UnrouteStmt& u) {
            d_.error(u.loc, Code::UnrouteNoTarget, std::format("unroute « {} » : aucune route héritée de ce nom", u.name));
        });

    std::uint32_t id = 1;
    for (std::size_t i = 0; i < merged.size(); ++i) {
        const auto& [s, origin] = merged[i];
        ir::Route r;
        r.id = id++;
        r.routeset = origin;
        r.loc = s->loc;
        if (s->name) {
            r.name = *s->name;
        } else {
            r.name = std::format("{}.route#{}", origin, i + 1);
            r.auto_named = true;
        }
        r.in_ifaces = on(origin);
        r.gateway = s->gateway;
        if (s->via) {
            r.via = *s->via;
        } else if (auto v = via(origin)) {
            r.via = *v;
        } else {
            d_.error(s->loc, Code::RouteNoVia,
                     std::format("route « {} » sans 'via' ni 'via' par défaut du routeset « {} »", r.name, origin));
        }
        const Expanded ctx{.loc = s->loc, .seq = s->seq, .module = std::string(root_name)};
        if (auto d = dnf(s->expr, ctx, true))
            r.dnf = std::move(*d);
        cfg.routes.push_back(std::move(r));
    }
    routes_mode_ = false;
}

// --- Racines additionnelles (D18) -------------------------------------------------------------

// Chaque racine additionnelle devient un parent ajouté à la fin de la liste
// `extends` de la racine principale, dans l'ordre d'activation. À appeler
// avant toute linéarisation (le graphe est ensuite figé et mémoïsé).
template <Module M>
void Resolver::add_extra_roots(Hierarchy<M>& h, M& root, const std::vector<std::string>& extras,
                               std::string_view kind) {
    const SourceLoc loc{file_.path, 0, 0};
    for (const auto& name : extras) {
        if (!h.find(name)) {
            d_.error(loc, Code::RootNotFound,
                     std::format("{} activé « {} » introuvable dans la configuration", kind, name),
                     std::format("retirez-le avec 'lfwall {} disable {}'", kind, name));
            continue;
        }
        // Déjà atteint (racine, héritage, racine additionnelle précédente) :
        // sans effet, l'ordre de fusion reste celui de l'héritage.
        if (h.reaches(root.name, name))
            continue;
        if (h.reaches(name, root.name)) {
            d_.error(loc, Code::RulesetCycle,
                     std::format("{} « {} » hérite de la racine « {} » : il ne peut pas être une racine additionnelle",
                                 kind, name, root.name));
            continue;
        }
        root.parents.push_back({name, loc});
    }
}

// --- Point d'entrée ---------------------------------------------------------------------------

ir::Config Resolver::run() {
    ir::Config cfg;
    cfg.version = file_.version;
    cfg.source_file = file_.path;

    root_rs_.name = root_name;
    root_rs_.loc = {file_.path, 1, 1};
    root_rt_.name = root_name;
    root_rt_.loc = {file_.path, 1, 1};
    collect(file_.items, root_rs_);
    rulesets_h_.add(&root_rs_);
    routesets_h_.add(&root_rt_);

    root_ = opts_.root_ruleset.empty() ? std::string(root_name) : opts_.root_ruleset;
    if (!rulesets_h_.find(root_)) {
        std::vector<std::string> known(rulesets_h_.names().begin(), rulesets_h_.names().end());
        const auto best = closest_match(root_, known);
        d_.error({file_.path, 0, 0}, Code::RootNotFound, std::format("--root : ruleset « {} » introuvable", root_),
                 best.empty() ? std::string() : did_you_mean(root_, best));
        root_ = root_name;
    }
    add_extra_roots(rulesets_h_, root_ == root_name ? root_rs_ : *rulesets_.at(root_), opts_.extra_rulesets,
                    "ruleset");
    if (const auto rt = opts_.root_routeset; rt.empty() || rt == root_name)
        add_extra_roots(routesets_h_, root_rt_, opts_.extra_routesets, "routeset");
    else if (const auto it = routesets_.find(rt); it != routesets_.end())
        add_extra_roots(routesets_h_, *it->second, opts_.extra_routesets, "routeset");
    // (routeset racine introuvable : signalé par build_routes)
    table(std::string(root_name));
    // Parents inconnus et cycles : vérifiés pour tous les modules, compilés
    // ou non (validation statique, 3.8).
    for (const auto& name : std::vector<std::string>(rulesets_h_.names().begin(), rulesets_h_.names().end()))
        rulesets_h_.check(name);
    for (const auto& name : std::vector<std::string>(routesets_h_.names().begin(), routesets_h_.names().end()))
        routesets_h_.check(name);
    lin_ = rulesets_h_.linearize(root_);
    table(root_);
    cfg.root_ruleset = root_;
    cfg.rulesets = lin_;

    build_chains(cfg);
    build_routes(cfg);
    cfg.default_verdict = file_default_ ? std::optional<ir::Verdict>(file_default_->first) : std::nullopt;
    if (file_ct_timeouts_)
        cfg.ct_timeouts = file_ct_timeouts_->first;

    // Tout set du scope compilé est validé, même non référencé (3.8).
    for (const auto& mod : lin_)
        for (const auto* sd : rulesets_h_.find(mod)->sets)
            (void)compile_set(*sd, mod);
    for (const auto* sd : root_rs_.sets)
        (void)compile_set(*sd, std::string(root_name));

    // Sets : référencés + dynamiques visibles (gérables via `lfwall set`).
    for (const auto* t : {&tables_.at(root_), &tables_.at(std::string(root_name))})
        for (const auto& [name, decl] : *t)
            if (decl.set && decl.set->dynamic && !used_sets_.contains(name))
                used_sets_.emplace(name, compile_set(*decl.set, decl.owner).set);
    for (auto& [_, s] : used_sets_)
        cfg.sets.push_back(std::move(s));
    return cfg;
}

} // namespace

Result resolve(const ast::File& file, const Options& opts) {
    Result r;
    Resolver res(file, opts, r.diags);
    r.config = res.run();
    return r;
}

} // namespace fw::sema
