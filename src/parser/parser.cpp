#include "parser/parser.hpp"

#include "common/files.hpp"
#include "common/parse.hpp"
#include "parser/control.hpp"
#include "parser/grammar.hpp"

#include <tao/pegtl.hpp>
#include <tao/pegtl/extra/parse_tree.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <memory>
#include <optional>
#include <ranges>
#include <set>

namespace fw::parser {

namespace {

namespace p = tao::pegtl;
namespace g = grammar;
namespace fs = std::filesystem;

using Input = p::text_view_input<>;
using Node = p::parse_tree::node_t<Input>;

// Nœuds conservés dans l'arbre ; tous gardent leur texte source.
template <typename Rule>
using selector = p::parse_tree::selector<
    Rule,
    p::parse_tree::store_content::on<
        // feuilles
        g::ident, g::number, g::string_lit, g::cidr_lit, g::ip_lit, g::range_lit, g::scaled_num,
        g::len_range, g::duration_lit, g::rate_lit, g::v_allow, g::v_drop, g::v_inspect, g::v_reject, g::addr_any,
        g::domain_lit, g::h_ingress, g::h_egress, g::mod_log, g::mod_log_rate, g::mod_counter, g::set_dynamic,
        // expressions
        g::m_from, g::m_to, g::m_proto_num, g::m_dport, g::m_sport, g::m_port, g::m_state, g::m_conns,
        g::m_vlan, g::m_cvlan,
        g::m_len, g::m_proto_name, g::m_not, g::port_list, g::conj, g::conj_after_or, g::expr,
        g::mod_ttl, g::mod_timeout, g::mod_on_miss, g::mod_limit, g::mod_reject_kind, g::comment_clause, g::with_clause,
        // instructions
        g::rule_stmt, g::policy_stmt, g::unrule_stmt, g::macro_use, g::macro_params, g::set_decl,
        g::macro_decl, g::on_clause, g::anon_chain, g::chain_def, g::via_clause, g::gateway_clause,
        g::route_stmt, g::unroute_stmt, g::default_decl, g::ct_to_key, g::ct_to_item, g::ct_timeouts_decl,
        g::extends_clause, g::ruleset_decl,
        g::routeset_decl, g::include_decl, g::version_decl, g::block, g::recover, g::stray_rbrace,
        g::m_flags, g::m_icmp, g::m_frag, g::name_tok, g::masquerade_stmt, g::snat_stmt>>;

// Mots-clés d'instruction, pour les suggestions sur un mot inconnu.
constexpr std::array statement_keywords{
    "version", "include", "set", "macro", "chain", "ruleset", "routeset", "route",
    "unroute", "rule", "unrule", "default", "ct", "policy", "ingress", "egress",
    "masquerade", "snat",
};
constexpr std::array state_names{"new", "established", "related", "invalid"};

enum class Ctx { File, Ruleset, Routeset, Chain, Macro };

std::string_view ctx_name(Ctx c) {
    switch (c) {
    case Ctx::File: return "au niveau fichier";
    case Ctx::Ruleset: return "dans un ruleset";
    case Ctx::Routeset: return "dans un routeset";
    case Ctx::Chain: return "dans une chaîne";
    case Ctx::Macro: return "dans un corps de macro";
    }
    std::unreachable();
}

// Contenu d'un bloc, selon le contexte.
struct Body {
    std::vector<ast::Item> items;
    std::vector<ast::ChainStmt> stmts;
};

struct Session;

// Construit l'AST d'un fichier à partir de son arbre PEGTL.
class Builder {
public:
    Builder(Session& s, std::string file, fs::path dir, std::vector<SyntaxError> syntax)
        : s_(s), file_(std::move(file)), dir_(std::move(dir)), syntax_(std::move(syntax)) {}

    void build_file(const Node& root, Ctx ctx, Body& out, int* version);

private:
    SourceLoc loc(const Node& n) const { return {file_, n.begin.line, n.begin.column}; }

    void error(const Node& n, Code c, std::string msg, std::string sugg = {});
    void statements(const Node& parent, Ctx ctx, Body& out);
    void statement(const Node& n, Ctx ctx, Body& out, bool first);
    bool allowed(const Node& n, Ctx ctx, std::initializer_list<Ctx> ok, std::string_view what);

    // valeurs
    std::string text(const Node& n) const { return std::string(n.data); }
    std::string string_value(const Node& n);
    std::optional<std::uint64_t> number_value(const Node& n);
    std::optional<std::uint64_t> scaled_value(std::string_view s, const Node& n);
    std::optional<ast::Range> range_value(const Node& n);
    std::optional<net::Cidr> cidr_value(const Node& n);
    void bare_ip(const Node& n);
    std::optional<std::uint32_t> duration_value(const Node& n);
    std::optional<ir::Rate> rate_value(const Node& n);
    std::optional<ir::Verdict> verdict_value(const Node& n);

    // constructions
    std::optional<ast::Term> matcher(const Node& n, bool negated);
    ast::Expr expr(const Node& n);
    ast::Modifiers with_clause(const Node& n);
    std::vector<ast::Iface> ifaces(const Node& on_clause);
    std::vector<ast::Parent> parents(const Node& extends_clause);
    std::optional<ast::Arg> arg(const Node& n);

    ast::RuleStmt rule(const Node& n);
    ast::PolicyStmt policy(const Node& n);
    ast::MasqueradeStmt masquerade(const Node& n);
    ast::SnatStmt snat(const Node& n);
    ast::DefaultStmt default_stmt(const Node& n);
    ast::CtTimeoutsStmt ct_timeouts_stmt(const Node& n);
    ast::MacroUse macro_use(const Node& n);
    ast::SetDecl set(const Node& n);
    ast::MacroDecl macro(const Node& n);
    ast::ChainDecl chain(const Node& n);
    ast::RouteStmt route(const Node& n);
    ast::RulesetDecl ruleset(const Node& n);
    ast::RoutesetDecl routeset(const Node& n);
    void include(const Node& n, Ctx ctx, Body& out);

    Session& s_;
    std::string file_;
    fs::path dir_;
    std::vector<SyntaxError> syntax_;
    std::set<fs::path> included_here_; // dédup. par fichier incluant (3.4)
};

// Profondeur d'imbrication `{ … }` hors chaînes et commentaires, ou position
// du premier dépassement de `max_nesting_depth`.
std::optional<SourceLoc> too_deep(std::string_view s, const std::string& name) {
    std::size_t depth = 0, line = 1, col = 1;
    for (std::size_t i = 0; i < s.size(); ++i, ++col) {
        const char c = s[i];
        if (c == '\n') {
            ++line;
            col = 0;
        } else if (c == '#') {
            while (i + 1 < s.size() && s[i + 1] != '\n')
                ++i;
        } else if (c == '/' && i + 1 < s.size() && s[i + 1] == '*') {
            const auto end = s.find("*/", i + 2);
            for (const auto j : std::views::iota(i, end == std::string_view::npos ? s.size() : end))
                if (s[j] == '\n')
                    ++line;
            i = end == std::string_view::npos ? s.size() : end + 1;
        } else if (c == '"') {
            while (++i < s.size() && s[i] != '"' && s[i] != '\n')
                if (s[i] == '\\')
                    ++i;
        } else if (c == '{' && ++depth > max_nesting_depth) {
            return SourceLoc{name, line, col};
        } else if (c == '}' && depth > 0) {
            --depth;
        }
    }
    return std::nullopt;
}

struct Session {
    Diagnostics diags;
    ParseOptions opts;
    std::uint64_t seq = 0;              // ordre global de déclaration
    std::vector<fs::path> stack;        // fichiers en cours (cycles)

    // Parse `source` et ajoute son contenu à `out` dans le contexte `ctx`.
    void parse_text(std::string_view source, const std::string& name, const fs::path& dir, Ctx ctx,
                    Body& out, int* version) {
        if (const auto at = too_deep(source, name)) {
            diags.error(*at, Code::NestingTooDeep,
                        std::format("imbrication de blocs {{ … }} au-delà de {} niveaux", max_nesting_depth));
            return;
        }
        SyntaxSink sink;
        Input in(source.data(), source.size());
        std::unique_ptr<Node> root;
        try {
            root = p::parse_tree::parse<g::file, selector, p::nothing, control>(in, sink);
        } catch (const p::parse_error_base&) {
            // Erreur hors de toute instruction (ex. commentaire non terminé en
            // tête de fichier) : déjà enregistrée par le contrôle.
        }
        for (const auto& e : sink.errors)
            diags.error({name, e.line, e.column}, e.code, e.message);
        if (!root)
            return;
        Builder b(*this, name, dir, std::move(sink.errors));
        b.build_file(*root, ctx, out, version);
    }

    // Lit un fichier (entrée ou include) avec la politique de confiance
    // appliquée DÈS l'ouverture (openat2 + fstat) : le contenu est lu dans la
    // foulée depuis ce même descripteur — aucune fenêtre TOCTOU entre contrôle
    // et lecture (S6, CWE-367).
    std::optional<std::string> load(const fs::path& path, const std::string& display, const SourceLoc& from) {
        auto opened = open_trusted(path, opts.trusted_files_only);
        if (!opened) {
            if (opts.trusted_files_only)
                diags.error(from, Code::UntrustedFile,
                            std::format("{} : refusé pour un déploiement root (8.2)", opened.error()));
            else
                diags.error(from, Code::IncludeNotFound, std::format("fichier introuvable : '{}'", display));
            return std::nullopt;
        }
        auto text = read_from_fd(opened->fd.get());
        if (!text) {
            diags.error(from, Code::IncludeNotFound, std::format("lecture impossible : '{}'", opened.error()));
            return std::nullopt;
        }
        return std::move(*text);
    }

    void parse_path(const fs::path& path, const std::string& display, const SourceLoc& from, Ctx ctx,
                    Body& out, int* version) {
        const auto text = load(path, display, from);
        if (!text)
            return;
        stack.push_back(canonical_or_self(path));
        parse_text(*text, display, path.parent_path(), ctx, out, version);
        stack.pop_back();
    }

    static fs::path canonical_or_self(const fs::path& p) {
        std::error_code ec;
        auto c = fs::weakly_canonical(p, ec);
        return ec ? p.lexically_normal() : c;
    }
};

void Builder::error(const Node& n, Code c, std::string msg, std::string sugg) {
    s_.diags.error(loc(n), c, std::move(msg), std::move(sugg));
}

void Builder::build_file(const Node& root, Ctx ctx, Body& out, int* version) {
    bool first = true;
    for (const auto& c : root.children) {
        if (c->is_type<g::version_decl>()) {
            if (!first) {
                error(*c, Code::MisplacedItem, "'version' doit être la première instruction du fichier");
            } else if (const auto v = number_value(*c->children.front())) {
                if (*v < min_dsl_version || *v > max_dsl_version)
                    error(*c, Code::VersionNotSupported,
                          std::format("version {} du langage non supportée (supportées : {}..{})", *v,
                                      min_dsl_version, max_dsl_version));
                else if (version)
                    *version = static_cast<int>(*v);
            }
        } else {
            statement(*c, ctx, out, first);
        }
        first = false;
    }
}

void Builder::statements(const Node& parent, Ctx ctx, Body& out) {
    for (const auto& c : parent.children)
        statement(*c, ctx, out, false);
}

bool Builder::allowed(const Node& n, Ctx ctx, std::initializer_list<Ctx> ok, std::string_view what) {
    if (std::ranges::contains(ok, ctx))
        return true;
    error(n, Code::MisplacedItem, std::format("{} interdit {}", what, ctx_name(ctx)));
    return false;
}

void Builder::statement(const Node& n, Ctx ctx, Body& out, bool /*first*/) {
    using enum Ctx;
    if (n.is_type<g::version_decl>()) {
        error(n, Code::MisplacedItem, "'version' doit être la première instruction du fichier");
    } else if (n.is_type<g::include_decl>()) {
        if (allowed(n, ctx, {File, Ruleset, Routeset}, "'include'"))
            include(n, ctx, out);
    } else if (n.is_type<g::set_decl>()) {
        if (allowed(n, ctx, {File, Ruleset}, "'set'"))
            out.items.emplace_back(set(n));
    } else if (n.is_type<g::macro_decl>()) {
        if (allowed(n, ctx, {File, Ruleset}, "'macro'"))
            out.items.emplace_back(macro(n));
    } else if (n.is_type<g::chain_def>() || n.is_type<g::anon_chain>()) {
        if (ctx == Routeset)
            error(n, Code::MisplacedItem, "chaîne interdite dans un routeset (3.8)");
        else if (allowed(n, ctx, {File, Ruleset}, "une chaîne"))
            out.items.emplace_back(chain(n));
    } else if (n.is_type<g::ruleset_decl>()) {
        if (allowed(n, ctx, {File, Ruleset}, "'ruleset'"))
            out.items.emplace_back(ruleset(n));
    } else if (n.is_type<g::routeset_decl>()) {
        if (allowed(n, ctx, {File}, "'routeset'"))
            out.items.emplace_back(routeset(n));
    } else if (n.is_type<g::route_stmt>()) {
        if (ctx == Ruleset)
            error(n, Code::MisplacedItem, "route interdite dans un ruleset : utilisez un routeset (3.8)");
        else if (allowed(n, ctx, {File, Routeset}, "'route'"))
            out.items.emplace_back(route(n));
    } else if (n.is_type<g::unroute_stmt>()) {
        if (allowed(n, ctx, {Routeset}, "'unroute'"))
            out.items.emplace_back(ast::UnrouteStmt{string_value(*n.children.front()), loc(n)});
    } else if (n.is_type<g::rule_stmt>()) {
        if (allowed(n, ctx, {Chain, Macro}, "une règle"))
            out.stmts.emplace_back(rule(n));
    } else if (n.is_type<g::policy_stmt>()) {
        if (allowed(n, ctx, {Chain}, "'policy'"))
            out.stmts.emplace_back(policy(n));
    } else if (n.is_type<g::masquerade_stmt>()) {
        if (allowed(n, ctx, {Chain}, "'masquerade'"))
            out.stmts.emplace_back(masquerade(n));
    } else if (n.is_type<g::snat_stmt>()) {
        if (allowed(n, ctx, {Chain}, "'snat'"))
            out.stmts.emplace_back(snat(n));
    } else if (n.is_type<g::default_decl>()) {
        if (allowed(n, ctx, {File}, "'default'"))
            out.items.emplace_back(default_stmt(n));
    } else if (n.is_type<g::ct_timeouts_decl>()) {
        if (allowed(n, ctx, {File}, "'ct timeouts'"))
            out.items.emplace_back(ct_timeouts_stmt(n));
    } else if (n.is_type<g::unrule_stmt>()) {
        if (allowed(n, ctx, {Chain}, "'unrule'"))
            out.stmts.emplace_back(ast::UnruleStmt{string_value(*n.children.front()), loc(n)});
    } else if (n.is_type<g::macro_use>()) {
        if (allowed(n, ctx, {Chain, Macro}, "un appel de macro"))
            out.stmts.emplace_back(macro_use(n));
    } else if (n.is_type<g::stray_rbrace>()) {
        error(n, Code::Syntax, "'}' sans '{' correspondant");
    } else if (n.is_type<g::recover>()) {
        // Erreur déjà enregistrée par le contrôle dans cette instruction ?
        const auto lo = n.begin.count, hi = n.end.count;
        if (std::ranges::any_of(syntax_, [&](const SyntaxError& e) { return e.offset >= lo && e.offset <= hi; }))
            return;
        const auto word = std::string(n.data.substr(0, n.data.find_first_of(" \t\r\n;{}(\"")));
        const auto best = closest_match(word, statement_keywords);
        error(n, Code::UnknownKeyword, std::format("instruction inattendue « {} »", word),
              best.empty() ? std::string() : did_you_mean(word, best));
    }
}

// --- Valeurs -------------------------------------------------------------------

std::string Builder::string_value(const Node& n) {
    const auto raw = n.data.substr(1, n.data.size() - 2);
    std::string out;
    out.reserve(raw.size());
    for (std::size_t i = 0; i < raw.size(); ++i)
        // Un antislash final isolé (pas de caractère à échapper) est conservé
        // littéralement, sans lire au-delà de la chaîne.
        out += (raw[i] == '\\' && i + 1 < raw.size()) ? raw[++i] : raw[i];
    return out;
}

std::optional<std::uint64_t> Builder::number_value(const Node& n) {
    const auto v = parse_uint<std::uint64_t>(n.data);
    if (!v)
        error(n, Code::InvalidNumber, std::format("nombre hors limites : {}", n.data));
    return v;
}

std::optional<std::uint64_t> Builder::scaled_value(std::string_view s, const Node& n) {
    std::uint64_t mult = 1;
    if (s.ends_with('k')) mult = 1'000;
    if (s.ends_with('m')) mult = 1'000'000;
    if (mult != 1)
        s.remove_suffix(1);
    const auto v = parse_uint<std::uint64_t>(s);
    if (!v || *v > UINT64_MAX / mult) {
        error(n, Code::InvalidNumber, std::format("nombre hors limites : {}", n.data));
        return std::nullopt;
    }
    return *v * mult;
}

std::optional<ast::Range> Builder::range_value(const Node& n) {
    const auto dots = n.data.find("..");
    const auto lo = scaled_value(n.data.substr(0, dots), n);
    const auto hi = scaled_value(n.data.substr(dots + 2), n);
    if (!lo || !hi)
        return std::nullopt;
    if (*lo > *hi) {
        error(n, Code::InvalidRange, std::format("plage invalide {} : borne basse > borne haute", n.data),
              std::format("{}..{}", *hi, *lo));
        return std::nullopt;
    }
    return ast::Range{*lo, *hi};
}

std::optional<net::Cidr> Builder::cidr_value(const Node& n) {
    const auto c = net::Cidr::parse(n.data);
    if (!c) {
        error(n, Code::InvalidCidr, std::format("CIDR invalide : {}", n.data));
    } else if (net::Cidr::has_host_bits(n.data)) {
        s_.diags.warning(loc(n), Code::WarnCidrHostBits,
                         std::format("CIDR {} a des bits d'hôte non nuls (masqué en {})", n.data, c->to_string()),
                         c->to_string());
    }
    return c;
}

void Builder::bare_ip(const Node& n) {
    const auto ip = net::IpAddr::parse(n.data);
    if (!ip) {
        error(n, Code::InvalidCidr, std::format("adresse IP invalide : {}", n.data));
        return;
    }
    error(n, Code::InvalidCidr, std::format("préfixe CIDR manquant : {}", n.data),
          std::format("{}/{}", n.data, ip->max_prefix()));
}

std::optional<std::uint32_t> Builder::duration_value(const Node& n) {
    const auto s = parse_duration_s(n.data);
    if (!s)
        error(n, Code::InvalidDuration, std::format("durée invalide : {}", n.data));
    return s.transform([](std::uint64_t v) { return static_cast<std::uint32_t>(v); });
}

std::optional<ir::Rate> Builder::rate_value(const Node& n) {
    const auto slash = n.data.find('/');
    const auto count = scaled_value(n.data.substr(0, slash), n);
    if (!count)
        return std::nullopt;
    // `10/s` : fenêtre implicite de 1 ; `10/1m` : fenêtre explicite.
    auto window = std::string(n.data.substr(slash + 1));
    if (window.size() == 1)
        window.insert(0, "1");
    const auto w = parse_duration_s(window);
    if (*count == 0 || !w) {
        error(n, Code::InvalidRate, std::format("taux invalide : {}", n.data));
        return std::nullopt;
    }
    return ir::Rate{*count, static_cast<std::uint32_t>(*w)};
}

std::optional<ir::Verdict> Builder::verdict_value(const Node& n) {
    if (n.is_type<g::v_allow>()) return ir::Verdict::Allow;
    if (n.is_type<g::v_drop>()) return ir::Verdict::Drop;
    if (n.is_type<g::v_inspect>()) return ir::Verdict::Inspect;
    if (n.is_type<g::v_reject>()) return ir::Verdict::Reject;
    return std::nullopt;
}

// --- Expressions -----------------------------------------------------------------

std::optional<ast::Term> Builder::matcher(const Node& n, bool negated) {
    ast::Term t{.negated = negated, .loc = loc(n)};
    if (n.is_type<g::m_not>())
        return matcher(*n.children.front(), true);

    const auto addr = [&](bool to) -> std::optional<ast::Term> {
        const auto& v = *n.children.front();
        ast::MAddr m{.to = to};
        if (v.is_type<g::addr_any>()) {
            m.spec = ast::AnyAddr{};
        } else if (v.is_type<g::domain_lit>()) {
            m.spec = ast::DomainLit{string_value(*v.children.front())};
        } else if (v.is_type<g::cidr_lit>()) {
            const auto c = cidr_value(v);
            if (!c)
                return std::nullopt;
            m.spec = ast::CidrLit{*c};
        } else if (v.is_type<g::ip_lit>()) {
            bare_ip(v);
            return std::nullopt;
        } else {
            m.spec = ast::IdentRef{text(v)};
        }
        t.m = std::move(m);
        return t;
    };
    const auto ports = [&](bool source) -> std::optional<ast::Term> {
        const auto& v = *n.children.front();
        ast::MPort m{.source = source};
        if (v.is_type<g::port_list>()) {
            std::vector<std::uint16_t> list;
            for (const auto& c : v.children) {
                const auto x = number_value(*c);
                if (!x)
                    return std::nullopt;
                if (*x > 65535) {
                    error(*c, Code::InvalidPort, std::format("port hors limites : {}", *x));
                    return std::nullopt;
                }
                list.push_back(static_cast<std::uint16_t>(*x));
            }
            m.spec = std::move(list);
        } else if (v.is_type<g::range_lit>()) {
            const auto r = range_value(v);
            if (!r)
                return std::nullopt;
            m.spec = *r;
        } else if (v.is_type<g::number>()) {
            const auto x = number_value(v);
            if (!x)
                return std::nullopt;
            m.spec = ast::Number{*x};
        } else {
            m.spec = ast::IdentRef{text(v)};
        }
        t.m = std::move(m);
        return t;
    };

    // vlan / cvlan : comme les ports, mais borné à 4094 (12 bits) ; `none` = 0.
    const auto vlans = [&](bool cvlan) -> std::optional<ast::Term> {
        // `vlan none` : le mot-clé `none` ne produit pas de nœud feuille →
        // children vide = none (id 0).
        if (n.children.empty()) {
            ast::MVlan m{.cvlan = cvlan, .spec = ast::Number{0}};
            t.m = std::move(m);
            return t;
        }
        const auto& v = *n.children.front();
        ast::MVlan m{.cvlan = cvlan};
        if (v.is_type<g::kw_none>()) {
            m.spec = ast::Number{0};
        } else if (v.is_type<g::port_list>()) {
            std::vector<std::uint16_t> list;
            for (const auto& c : v.children) {
                const auto x = number_value(*c);
                if (!x)
                    return std::nullopt;
                if (*x > 4094) {
                    error(*c, Code::InvalidPort, std::format("VLAN id hors limites (0..4094) : {}", *x));
                    return std::nullopt;
                }
                list.push_back(static_cast<std::uint16_t>(*x));
            }
            m.spec = std::move(list);
        } else if (v.is_type<g::range_lit>()) {
            const auto r = range_value(v);
            if (!r)
                return std::nullopt;
            if (r->hi > 4094) {
                error(v, Code::InvalidPort, std::format("VLAN id hors limites (0..4094) : {}", r->hi));
                return std::nullopt;
            }
            m.spec = *r;
        } else if (v.is_type<g::number>()) {
            const auto x = number_value(v);
            if (!x)
                return std::nullopt;
            if (*x > 4094) {
                error(v, Code::InvalidPort, std::format("VLAN id hors limites (0..4094) : {}", *x));
                return std::nullopt;
            }
            m.spec = ast::Number{*x};
        } else {
            m.spec = ast::IdentRef{text(v)};
        }
        t.m = std::move(m);
        return t;
    };

    if (n.is_type<g::m_from>()) return addr(false);
    if (n.is_type<g::m_to>()) return addr(true);
    if (n.is_type<g::m_dport>() || n.is_type<g::m_port>()) return ports(false);
    if (n.is_type<g::m_sport>()) return ports(true);
    if (n.is_type<g::m_vlan>()) return vlans(false);
    if (n.is_type<g::m_cvlan>()) return vlans(true);
    if (n.is_type<g::m_flags>()) {
        ast::MFlags m;
        for (const auto& c : n.children)
            m.names.push_back(text(*c));
        t.m = std::move(m);
        return t;
    }
    if (n.is_type<g::m_icmp>()) {
        ast::MIcmp m;
        const auto& tv = *n.children.front();
        if (tv.is_type<g::number>()) {
            const auto v = number_value(tv);
            if (!v || *v > 255) {
                error(tv, Code::InvalidNumber, "type ICMP : nombre attendu (0..255)");
                return std::nullopt;
            }
            m.type = ast::Number{*v};
        } else {
            // tok<> avale les blancs suivants dans le texte du nœud : trim.
            std::string name = text(tv);
            while (!name.empty() && (name.back() == ' ' || name.back() == '\t' || name.back() == '\n' ||
                                     name.back() == '\r'))
                name.pop_back();
            m.type = name;
        }
        if (n.children.size() > 1)
            if (const auto code = number_value(*n.children[1]))
                m.code = *code;
        t.m = std::move(m);
        return t;
    }
    if (n.is_type<g::m_frag>()) {
        t.m = ast::MFrag{};
        return t;
    }
    if (n.is_type<g::m_proto_name>()) {
        t.m = ast::MProto{ast::IdentRef{text(*n.children.front())}};
        return t;
    }
    if (n.is_type<g::m_proto_num>()) {
        const auto v = number_value(*n.children.front());
        if (!v)
            return std::nullopt;
        if (*v > 255) {
            error(n, Code::InvalidProto, std::format("numéro de protocole hors limites : {}", *v));
            return std::nullopt;
        }
        t.m = ast::MProto{ast::Number{*v}};
        return t;
    }
    if (n.is_type<g::m_state>()) {
        ast::MState m;
        for (const auto& c : n.children) {
            const auto name = text(*c);
            const auto it = std::ranges::find(state_names, name);
            if (it == state_names.end()) {
                const auto best = closest_match(name, state_names);
                error(*c, Code::InvalidState, std::format("état inconnu « {} »", name),
                      best.empty() ? std::string() : did_you_mean(name, best));
                return std::nullopt;
            }
            m.mask |= 1u << (it - state_names.begin());
        }
        t.m = m;
        return t;
    }
    if (n.is_type<g::m_conns>()) {
        const auto r = rate_value(*n.children.front());
        if (!r)
            return std::nullopt;
        t.m = ast::MConns{*r};
        return t;
    }
    if (n.is_type<g::m_len>()) {
        const auto& v = *n.children.front();
        std::optional<ast::Range> r;
        if (v.is_type<g::len_range>()) {
            r = range_value(v);
        } else if (const auto x = scaled_value(v.data, v)) {
            r = ast::Range{*x, *x};
        }
        if (!r)
            return std::nullopt;
        if (r->hi > 65535) {
            error(v, Code::InvalidRange, std::format("taille IP hors limites (max 65535) : {}", v.data));
            return std::nullopt;
        }
        t.m = ast::MLen{{static_cast<std::uint32_t>(r->lo), static_cast<std::uint32_t>(r->hi)}};
        return t;
    }
    return std::nullopt;
}

ast::Expr Builder::expr(const Node& n) {
    ast::Expr out;
    for (const auto& c : n.children) {
        ast::Conj conj;
        for (const auto& m : c->children)
            if (auto t = matcher(*m, false))
                conj.push_back(std::move(*t));
        out.push_back(std::move(conj));
    }
    return out;
}

ast::Modifiers Builder::with_clause(const Node& n) {
    ast::Modifiers m{.any = true, .loc = loc(n)};
    std::set<std::string_view> seen;
    for (const auto& c : n.children) {
        const std::string_view kw =
            c->is_type<g::mod_log_rate>() ? std::string_view{"log rate"} : c->data.substr(0, c->data.find_first_of(" \t\r\n"));
        if (!seen.insert(kw).second)
            error(*c, Code::ModifierInvalid, std::format("modificateur '{}' répété", kw));
        if (c->is_type<g::mod_log_rate>()) {
            // `log rate N/s` : GCRA sur les événements de log — implique `log`.
            m.value.log_rate = rate_value(*c->children.front());
            m.value.log = true;
        } else if (c->is_type<g::mod_log>()) {
            m.value.log = true;
        } else if (c->is_type<g::mod_counter>()) {
            m.value.counter = true;
        } else if (c->is_type<g::mod_ttl>()) {
            m.value.ttl_s = duration_value(*c->children.front());
        } else if (c->is_type<g::mod_timeout>()) {
            m.value.timeout_s = duration_value(*c->children.front());
        } else if (c->is_type<g::mod_on_miss>()) {
            if (const auto v = verdict_value(*c->children.front()); v == ir::Verdict::Inspect)
                error(*c, Code::ModifierInvalid, "'on-miss' exige un verdict concret (allow ou drop)");
            else if (v)
                m.value.on_miss = *v;
        } else if (c->is_type<g::mod_limit>()) {
            m.value.limit = rate_value(*c->children.front());
        } else if (c->is_type<g::mod_reject_kind>()) {
            // `reject with tcp-reset|icmp-unreachable|icmp-admin-prohibited`
            if (c->data.starts_with("tcp-reset"))
                m.value.reject_kind = ir::RejectKind::TcpReset;
            else if (c->data.starts_with("icmp-admin-prohibited"))
                m.value.reject_kind = ir::RejectKind::IcmpAdminProhibited;
            else
                m.value.reject_kind = ir::RejectKind::IcmpPortUnreachable;
        } else if (c->is_type<g::comment_clause>()) {
            // O43: single comment per rule/policy (duplicate already flagged above); bounded 128 chars.
            auto text = string_value(*c->children.front());
            if (text.size() > 128)
                error(*c, Code::InvalidString, "commentaire trop long (128 caractères au total)");
            else if (m.value.comment.empty())
                m.value.comment = std::move(text);
        }
    }
    return m;
}

std::vector<ast::Iface> Builder::ifaces(const Node& on) {
    std::vector<ast::Iface> out;
    for (const auto& c : on.children) {
        auto name = string_value(*c);
        if (std::ranges::contains(out, name, &ast::Iface::name))
            error(*c, Code::ChainDuplicateIface, std::format("interface \"{}\" en double dans la clause 'on'", name));
        else if (name.empty() || name.size() > 15)
            error(*c, Code::Syntax, std::format("nom d'interface invalide : \"{}\"", name));
        else
            out.push_back({std::move(name), loc(*c)});
    }
    return out;
}

std::vector<ast::Parent> Builder::parents(const Node& ext) {
    std::vector<ast::Parent> out;
    for (const auto& c : ext.children)
        out.push_back({text(*c), loc(*c)});
    return out;
}

std::optional<ast::Arg> Builder::arg(const Node& n) {
    ast::Arg a{.loc = loc(n)};
    if (n.is_type<g::cidr_lit>()) {
        const auto c = cidr_value(n);
        if (!c)
            return std::nullopt;
        a.value = ast::CidrLit{*c};
    } else if (n.is_type<g::ip_lit>()) {
        bare_ip(n);
        return std::nullopt;
    } else if (n.is_type<g::range_lit>()) {
        const auto r = range_value(n);
        if (!r)
            return std::nullopt;
        a.value = *r;
    } else if (n.is_type<g::number>()) {
        const auto v = number_value(n);
        if (!v)
            return std::nullopt;
        a.value = ast::Number{*v};
    } else if (n.is_type<g::string_lit>()) {
        a.value = ast::String{string_value(n)};
    } else {
        a.value = ast::IdentRef{text(n)};
    }
    return a;
}

// --- Instructions ----------------------------------------------------------------

ast::RuleStmt Builder::rule(const Node& n) {
    ast::RuleStmt r{.loc = loc(n), .seq = ++s_.seq};
    for (const auto& c : n.children) {
        if (c->is_type<g::string_lit>())
            r.name = string_value(*c);
        else if (const auto v = verdict_value(*c))
            r.verdict = *v;
        else if (c->is_type<g::expr>())
            r.expr = expr(*c);
        else if (c->is_type<g::with_clause>())
            r.mods = with_clause(*c);
    }
    if (r.name && r.name->empty())
        error(n, Code::Syntax, "nom de règle vide");
    return r;
}

ast::PolicyStmt Builder::policy(const Node& n) {
    ast::PolicyStmt p{.loc = loc(n)};
    for (const auto& c : n.children) {
        if (const auto v = verdict_value(*c))
            p.verdict = *v;
        else if (c->is_type<g::with_clause>())
            p.mods = with_clause(*c);
    }
    return p;
}

// NAT IPv4 (10.2) : `masquerade;` — l'adresse est celle de l'interface de la
// chaîne, relue au déploiement (loader, netlink) : rien à porter ici.
ast::MasqueradeStmt Builder::masquerade(const Node& n) {
    return ast::MasqueradeStmt{.loc = loc(n)};
}

// `snat to <IPv4>;` — l'adresse est fixe, donc résolue dès le parsing ; la
// famille (IPv4 seulement) est validée par le semi.
ast::SnatStmt Builder::snat(const Node& n) {
    ast::SnatStmt s{.loc = loc(n)};
    for (const auto& c : n.children) {
        if (!c->is_type<g::ip_lit>())
            continue;
        if (const auto ip = net::IpAddr::parse(c->data))
            s.ip = *ip;
        else
            error(*c, Code::InvalidCidr, std::format("adresse IP invalide : {}", c->data));
    }
    return s;
}

ast::DefaultStmt Builder::default_stmt(const Node& n) {
    ast::DefaultStmt d{.verdict = ir::Verdict::Drop, .loc = loc(n)};
    for (const auto& c : n.children)
        if (const auto v = verdict_value(*c))
            d.verdict = *v;
    return d;
}

ast::CtTimeoutsStmt Builder::ct_timeouts_stmt(const Node& n) {
    ast::CtTimeoutsStmt stmt{.loc = loc(n)};
    constexpr std::array ct_keys{"default", "tcp new", "tcp established", "tcp closing", "udp", "icmp"};
    const auto set_slot = [&](const Node& item, std::optional<std::uint32_t>& slot, std::string_view label,
                              std::optional<std::uint32_t> val) {
        if (!val)
            return;
        if (*val == 0) {
            error(item, Code::InvalidDuration, std::format("ct timeouts '{}' requires duration >= 1s", label));
            return;
        }
        if (slot) {
            error(item, Code::ModifierInvalid, std::format("duplicate ct timeout '{}'", label));
            return;
        }
        slot = *val;
    };
    for (const auto& item : n.children) {
        if (!item->is_type<g::ct_to_item>())
            continue;
        std::string k1, k2;
        std::optional<std::uint32_t> dur;
        for (const auto& ch : item->children) {
            if (ch->is_type<g::ct_to_key>())
                k1 = text(*ch);
            else if (ch->is_type<g::ident>())
                k2 = text(*ch);
            else if (ch->is_type<g::duration_lit>())
                dur = duration_value(*ch);
        }
        const std::string full = k2.empty() ? k1 : std::format("{} {}", k1, k2);
        if (full == "default")
            set_slot(*item, stmt.timeouts.default_s, full, dur);
        else if (full == "tcp new")
            set_slot(*item, stmt.timeouts.tcp_new_s, full, dur);
        else if (full == "tcp established")
            set_slot(*item, stmt.timeouts.tcp_established_s, full, dur);
        else if (full == "tcp closing")
            set_slot(*item, stmt.timeouts.tcp_closing_s, full, dur);
        else if (full == "udp")
            set_slot(*item, stmt.timeouts.udp_s, full, dur);
        else if (full == "icmp")
            set_slot(*item, stmt.timeouts.icmp_s, full, dur);
        else {
            const auto best = closest_match(full, ct_keys);
            error(*item, Code::ModifierInvalid, std::format("unknown ct timeout '{}'", full),
                  best.empty() ? "valid keys: default, tcp new, tcp established, tcp closing, udp, icmp"
                               : did_you_mean(full, best));
        }
    }
    return stmt;
}

ast::MacroUse Builder::macro_use(const Node& n) {
    ast::MacroUse u{.name = text(*n.children.front()), .loc = loc(n), .seq = ++s_.seq};
    for (const auto& c : n.children | std::views::drop(1))
        if (auto a = arg(*c))
            u.args.push_back(std::move(*a));
    return u;
}

ast::SetDecl Builder::set(const Node& n) {
    ast::SetDecl s{.name = text(*n.children.front()), .loc = loc(n), .seq = ++s_.seq};
    for (const auto& c : n.children | std::views::drop(1)) {
        if (c->is_type<g::set_dynamic>()) {
            s.dynamic = true;
        } else if (c->is_type<g::domain_lit>()) {
            s.elems.push_back({ast::DomainLit{string_value(*c->children.front())}, loc(*c)});
        } else if (c->is_type<g::cidr_lit>()) {
            if (const auto v = cidr_value(*c))
                s.elems.push_back({ast::CidrLit{*v}, loc(*c)});
        } else if (c->is_type<g::ip_lit>()) {
            bare_ip(*c);
        } else if (c->is_type<g::range_lit>()) {
            if (const auto r = range_value(*c))
                s.elems.push_back({*r, loc(*c)});
        } else if (c->is_type<g::number>()) {
            if (const auto v = number_value(*c))
                s.elems.push_back({ast::Number{*v}, loc(*c)});
        }
    }
    return s;
}

ast::MacroDecl Builder::macro(const Node& n) {
    ast::MacroDecl m{.name = text(*n.children.front()), .loc = loc(n), .seq = ++s_.seq};
    for (const auto& c : n.children | std::views::drop(1)) {
        if (c->is_type<g::macro_params>()) {
            for (const auto& p : c->children) {
                auto name = text(*p);
                if (std::ranges::contains(m.params, name))
                    error(*p, Code::DuplicateIdentifier, std::format("paramètre « {} » en double", name));
                m.params.push_back(std::move(name));
            }
        } else if (c->is_type<g::block>()) {
            Body body;
            statements(*c, Ctx::Macro, body);
            m.body = std::move(body.stmts);
        }
    }
    return m;
}

ast::ChainDecl Builder::chain(const Node& n) {
    ast::ChainDecl ch{.loc = loc(n)};
    for (const auto& c : n.children) {
        if (c->is_type<g::ident>()) {
            ch.name = text(*c);
        } else if (c->is_type<g::h_ingress>()) {
            ch.hook = ir::Hook::Ingress;
        } else if (c->is_type<g::h_egress>()) {
            ch.hook = ir::Hook::Egress;
        } else if (c->is_type<g::on_clause>()) {
            ch.ifaces = ifaces(*c);
        } else if (c->is_type<g::block>()) {
            Body body;
            statements(*c, Ctx::Chain, body);
            ch.body = std::move(body.stmts);
        }
    }
    return ch;
}

ast::RouteStmt Builder::route(const Node& n) {
    ast::RouteStmt r{.loc = loc(n), .seq = ++s_.seq};
    for (const auto& c : n.children) {
        if (c->is_type<g::string_lit>()) {
            r.name = string_value(*c);
        } else if (c->is_type<g::expr>()) {
            r.expr = expr(*c);
        } else if (c->is_type<g::gateway_clause>()) {
            const auto& ipn = *c->children.front();
            r.gateway = net::IpAddr::parse(ipn.data);
            if (!r.gateway)
                error(ipn, Code::InvalidCidr, std::format("adresse de gateway invalide : {}", ipn.data));
        } else if (c->is_type<g::via_clause>()) {
            r.via = string_value(*c->children.front());
        }
    }
    return r;
}

ast::RulesetDecl Builder::ruleset(const Node& n) {
    ast::RulesetDecl rs{.name = text(*n.children.front()), .loc = loc(n)};
    for (const auto& c : n.children | std::views::drop(1)) {
        if (c->is_type<g::extends_clause>()) {
            rs.extends = parents(*c);
        } else if (c->is_type<g::block>()) {
            Body body;
            statements(*c, Ctx::Ruleset, body);
            rs.items = std::move(body.items);
        }
    }
    return rs;
}

ast::RoutesetDecl Builder::routeset(const Node& n) {
    ast::RoutesetDecl rs{.name = text(*n.children.front()), .loc = loc(n)};
    for (const auto& c : n.children | std::views::drop(1)) {
        if (c->is_type<g::on_clause>()) {
            rs.on = ifaces(*c);
        } else if (c->is_type<g::via_clause>()) {
            rs.via = string_value(*c->children.front());
        } else if (c->is_type<g::extends_clause>()) {
            rs.extends = parents(*c);
        } else if (c->is_type<g::block>()) {
            Body body;
            statements(*c, Ctx::Routeset, body);
            rs.items = std::move(body.items);
        }
    }
    return rs;
}

void Builder::include(const Node& n, Ctx ctx, Body& out) {
    const auto rel = string_value(*n.children.front());
    const auto path = (dir_ / rel).lexically_normal();
    const auto canon = Session::canonical_or_self(path);
    if (std::ranges::contains(s_.stack, canon)) {
        error(n, Code::IncludeCycle, std::format("inclusion cyclique de '{}'", rel));
        return;
    }
    if (s_.stack.size() >= max_include_depth) {
        error(n, Code::IncludeDepth,
              std::format("profondeur d'inclusion > {} en incluant '{}'", max_include_depth, rel));
        return;
    }
    if (!included_here_.insert(canon).second)
        return; // inclusion idempotente
    s_.parse_path(path, path.string(), loc(n), ctx, out, nullptr);
}

ParseResult run(Session& s, std::optional<std::string_view> source, const std::string& name, const fs::path& dir,
                const fs::path* path) {
    Body body;
    int version = 1;
    std::optional<std::string> owned;
    if (!source) { // fichier d'entrée : lu sous la politique de confiance
        owned = s.load(*path, name, {name, 0, 0});
        if (!owned)
            return {ast::File{.path = name}, std::move(s.diags)};
        source = *owned;
    }
    if (path)
        s.stack.push_back(Session::canonical_or_self(*path));
    s.parse_text(*source, name, dir, Ctx::File, body, &version);
    return {ast::File{name, version, std::move(body.items)}, std::move(s.diags)};
}

} // namespace

ParseResult parse_file(const fs::path& path, const ParseOptions& opts) {
    Session s{.opts = opts};
    return run(s, std::nullopt, path.string(), path.parent_path(), &path);
}

ParseResult parse_string(std::string_view source, const std::string& name, const ParseOptions& opts) {
    Session s{.opts = opts};
    return run(s, source, name, fs::path(name).parent_path(), nullptr);
}

} // namespace fw::parser
