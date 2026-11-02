// lfwall — CLI (section 7).
//
// Codes de sortie : 0 succès ; 1 erreur (diagnostics sur stderr au format
// `fichier:ligne:col — code — message`) ; 2 usage ; 3 non implémenté.

#include "common/parse.hpp"
#include "compiler/maps.hpp"
#include "daemon/loader.hpp"
#include "daemon/state.hpp"
#include "frontend.hpp"
#include "parser/parser.hpp"

#include <argparse/argparse.hpp>

#include <unistd.h>

#include <charconv>
#include <cstdio>
#include <filesystem>
#include <print>
#include <ranges>

namespace {

namespace fs = std::filesystem;
using fw::json::Array;
using fw::json::Object;
using fw::json::Value;

constexpr int exit_ok = 0, exit_error = 1, exit_usage = 2, exit_unimplemented = 3;
constexpr int json_schema = 1;

void print_json(Value v) {
    auto& o = v.as_object();
    o.insert(o.begin(), {"schema", json_schema});
    std::println("{}", v.dump(true));
}

int fail(std::string_view msg) {
    std::println(stderr, "lfwall : {}", msg);
    return exit_error;
}

void print_diagnostics(const fw::Diagnostics& d) {
    for (const auto& x : d.sorted())
        std::println(stderr, "{}", x.format());
}

Value diagnostics_json(const fw::Diagnostics& d) {
    Array a;
    for (const auto& x : d.sorted())
        a.push_back(Object{{"file", x.loc.file},
                           {"line", x.loc.line},
                           {"column", x.loc.column},
                           {"code", fw::code_label(x.code)},
                           {"severity", x.severity() == fw::Severity::Error ? "error" : "warning"},
                           {"message", x.message},
                           {"suggestion", x.suggestion}});
    return a;
}

std::size_t warning_count(const fw::Diagnostics& d) {
    return static_cast<std::size_t>(std::ranges::count_if(d.all(), [](const auto& x) {
        return x.severity() == fw::Severity::Warning;
    }));
}

std::optional<std::chrono::seconds> parse_duration(std::string_view s) {
    return fw::parse_duration_s(s).transform([](std::uint64_t v) { return std::chrono::seconds(v); });
}

// Contexte d'une commande : store, état chargé et, pour une commande mutante,
// le verrou du répertoire d'état (deux `load` concurrents ne s'entrelacent
// jamais : numéros de révision et bascules de génération restent cohérents).
struct Session {
    fw::daemon::Store store{fw::daemon::default_state_dir()};
    fw::daemon::State state;
    std::optional<fw::Fd> lock;

    enum class Mode { ReadOnly, Mutating };

    static std::expected<Session, std::string> open(Mode mode) {
        Session s;
        if (mode == Mode::Mutating) {
            auto l = s.store.lock();
            if (!l)
                return std::unexpected(l.error());
            s.lock = std::move(*l);
        }
        auto st = s.store.state();
        if (!st)
            return std::unexpected(st.error());
        s.state = std::move(*st);
        return s;
    }

    [[nodiscard]] std::expected<fw::daemon::Revision, std::string> active() const {
        if (!state.active)
            return std::unexpected(std::string("aucune configuration déployée"));
        return store.revision(state.active);
    }
};

std::unique_ptr<fw::daemon::Loader> default_loader() {
    return fw::daemon::make_loader(fw::daemon::default_bpf_object(), fw::daemon::default_pin_dir());
}

// --- Résumé de `check` (7.1) ----------------------------------------------------

void print_summary(const fw::FrontendResult& r, const fs::path& file) {
    const auto& c = r.config;
    const auto rules = std::ranges::fold_left(c.chains | std::views::transform([](const auto& ch) { return ch.rules.size(); }),
                                              std::size_t{0}, std::plus{});
    const auto img = fw::compiler::compile(c);
    std::println("{} : valide ({} avertissement(s))", file.string(), warning_count(r.diags));
    std::println("  racine : {} · routeset : {} · script : {}", c.root_ruleset, c.root_routeset,
                 r.script_path.empty() ? "aucun" : r.script_path.string());
    std::println("  chaînes : {} · règles : {} · routes : {} · fonctions Luau : {} · sets : {}", c.chains.size(), rules,
                 c.routes.size(), c.inspect_functions().size(), c.sets.size());
    for (std::size_t i = 0; i < c.chains.size(); ++i) {
        const auto& ch = c.chains[i];
        const auto& ci = img.chains[i];
        std::println("  {:<10} {:<8} {:>4} règles  policy {:<7}  offload : préfixe {}/{} (éligibles {})",
                     ch.iface.empty() ? "*" : ch.iface, fw::ir::to_string(ch.hook), ch.rules.size(),
                     fw::ir::to_string(ch.policy.verdict), ci.offload_prefix, ch.rules.size(), ci.offload_eligible);
    }
}

Value summary_json(const fw::FrontendResult& r) {
    const auto img = fw::compiler::compile(r.config);
    Array chains;
    for (std::size_t i = 0; i < r.config.chains.size(); ++i) {
        const auto& ch = r.config.chains[i];
        chains.push_back(Object{{"name", ch.name},
                                {"hook", fw::ir::to_string(ch.hook)},
                                {"iface", ch.iface.empty() ? Value(nullptr) : Value(ch.iface)},
                                {"rules", ch.rules.size()},
                                {"offload", Object{{"eligible", img.chains[i].offload_eligible},
                                                   {"prefix", img.chains[i].offload_prefix}}}});
    }
    return Object{{"root_ruleset", r.config.root_ruleset},
                  {"root_routeset", r.config.root_routeset},
                  {"chains", std::move(chains)},
                  {"routes", r.config.routes.size()},
                  {"functions", r.config.inspect_functions().size()}};
}

// --- Chargement ------------------------------------------------------------------

fw::FrontendResult compile_request(const fw::daemon::LoadRequest& req, const fw::daemon::State& st) {
    // Un déploiement root n'accepte que des fichiers contrôlés par root (8.2).
    fw::FrontendRequest fr{.file = req.file, .script = req.script, .trusted_files_only = ::geteuid() == 0};
    fr.options.root_ruleset = req.root;
    fr.options.root_routeset = req.routeset;
    fr.options.extra_rulesets = st.extra_rulesets;
    fr.options.extra_routesets = st.extra_routesets;
    return fw::run_frontend(fr);
}

// Déploie un IR déjà validé ; met à jour l'état. `record` : nouvelle révision.
int deploy(Session& s, const fw::ir::Config& cfg, const fw::daemon::LoadRequest& req, bool record,
           std::uint32_t rollback_to = 0) {
    const auto gen = default_loader()->deploy(fw::compiler::compile(cfg), {.offload = req.offload});
    if (!gen)
        return fail(gen.error());
    auto& st = s.state;
    if (record) {
        const auto rev = s.store.add(req, cfg);
        if (!rev)
            return fail(rev.error());
        st.active = rev->number;
        st.last = req;
        std::println("révision {} déployée · génération {}", rev->number, *gen);
    } else {
        st.active = rollback_to;
        std::println("révision {} redéployée · génération {}", rollback_to, *gen);
    }
    st.generation = *gen;
    st.slots[*gen % st.slots.size()] = st.active;
    if (const auto w = s.store.save(st); !w)
        return fail(w.error());
    const std::array protect{st.active, st.slots[0], st.slots[1]};
    s.store.prune(fw::daemon::max_revisions, protect);
    return exit_ok;
}

int load(const fw::daemon::LoadRequest& req, bool dry_run, bool json) {
    auto s = Session::open(dry_run ? Session::Mode::ReadOnly : Session::Mode::Mutating);
    if (!s)
        return fail(s.error());
    const auto r = compile_request(req, s->state);
    print_diagnostics(r.diags);
    if (!r.ok())
        return exit_error;
    if (!dry_run)
        return deploy(*s, r.config, req, true);

    fw::daemon::Diff d;
    if (s->state.active) {
        const auto active = s->active();
        if (!active)
            return fail(active.error());
        d = fw::daemon::diff(active->config, r.config);
    } else {
        d = fw::daemon::diff({}, r.config);
    }
    const auto active_rev = s->state.active;
    if (json) {
        const auto list = [](const std::vector<std::string>& v) {
            return v | std::views::transform([](const auto& x) { return Value(x); }) | std::ranges::to<Array>();
        };
        print_json(Object{{"active", active_rev}, {"added", list(d.added)}, {"removed", list(d.removed)},
                          {"changed", list(d.changed)}});
        return exit_ok;
    }
    std::println("dry-run : comparaison avec la révision {}", active_rev ? std::to_string(active_rev) : "(aucune)");
    for (const auto& x : d.added) std::println("  + {}", x);
    for (const auto& x : d.removed) std::println("  - {}", x);
    for (const auto& x : d.changed) std::println("  ~ {}", x);
    if (d.empty())
        std::println("  aucun changement");
    return exit_ok;
}

int reload() {
    auto s = Session::open(Session::Mode::ReadOnly);
    if (!s)
        return fail(s.error());
    if (!s->state.last)
        return fail("aucune configuration chargée : utilisez 'lfwall load'");
    const auto req = *s->state.last;
    return load(req, false, false); // reprend le verrou lui-même
}

int rollback(std::optional<std::uint32_t> target) {
    auto s = Session::open(Session::Mode::Mutating);
    if (!s)
        return fail(s.error());
    auto& st = s->state;
    if (!target) {
        const auto revs = s->store.revisions();
        const auto it = std::ranges::lower_bound(revs, st.active);
        if (it == revs.begin())
            return fail("aucune révision antérieure à la révision active");
        target = *std::prev(it);
    }
    if (*target == st.active) {
        std::println("révision {} déjà active", *target);
        return exit_ok;
    }

    // Révision encore en place dans l'autre slot : simple bascule (5.1).
    const std::uint32_t other = 1 - st.generation % 2;
    if (st.slots[other] == *target && default_loader()->switch_to(other)) {
        st.active = *target;
        st.generation = other;
        if (const auto w = s->store.save(st); !w)
            return fail(w.error());
        std::println("révision {} réactivée · génération {} (bascule)", *target, other);
        return exit_ok;
    }
    // Sinon (ou slot inutilisable) : redéploiement complet de l'IR stocké —
    // jamais de relecture des `.fw` (3.4).
    const auto rev = s->store.revision(*target);
    if (!rev)
        return fail(rev.error());
    return deploy(*s, rev->config, rev->request, false, *target);
}

// Modules compilés dans la révision active (linéarisation, racines
// additionnelles comprises) ; vide si aucune.
std::vector<std::string> compiled_modules(const Session& s, bool routeset) {
    if (!s.state.active)
        return {};
    const auto rev = s.store.revision(s.state.active);
    if (!rev)
        return {};
    return routeset ? rev->config.routesets : rev->config.rulesets;
}

// Ajoute/retire une racine additionnelle (3.4, D18) puis recompile ; l'état
// n'est persisté que si le redéploiement réussit. Seules les racines
// additionnelles sont désactivables : la racine principale et les modules
// atteints par héritage depuis une racine active ne le sont pas.
int toggle_module(bool routeset, const std::string& name, bool enable) {
    auto s = Session::open(Session::Mode::Mutating);
    if (!s)
        return fail(s.error());
    auto& st = s->state;
    if (!st.last)
        return fail("aucune configuration chargée");
    const std::string_view kind = routeset ? "routeset" : "ruleset";
    auto& extras = routeset ? st.extra_routesets : st.extra_rulesets;
    const bool is_extra = std::ranges::contains(extras, name);
    const auto compiled = compiled_modules(*s, routeset);

    if (enable) {
        if (is_extra) {
            std::println("{} « {} » déjà actif", kind, name);
            return exit_ok; // idempotent (7)
        }
        if (std::ranges::contains(compiled, name)) {
            std::println("{} « {} » déjà atteint (racine ou héritage) : sans effet", kind, name);
            return exit_ok;
        }
        extras.push_back(name);
    } else {
        if (!is_extra) {
            if (std::ranges::contains(compiled, name))
                return fail(std::format("{} « {} » n'est pas une racine additionnelle (racine principale ou "
                                        "module hérité) : non désactivable",
                                        kind, name));
            std::println("{} « {} » déjà inactif", kind, name);
            return exit_ok;
        }
        std::erase(extras, name);
    }

    const auto req = *st.last;
    const auto r = compile_request(req, st);
    print_diagnostics(r.diags);
    if (!r.ok())
        return exit_error;
    if (!enable && std::ranges::contains(routeset ? r.config.routesets : r.config.rulesets, name))
        return fail(std::format("{} « {} » reste atteint par héritage depuis une racine active : non désactivable",
                                kind, name));
    return deploy(*s, r.config, req, true);
}

int list_modules(bool routeset, bool json) {
    auto session = Session::open(Session::Mode::ReadOnly);
    if (!session)
        return fail(session.error());
    const auto* st = &session->state;
    if (!st->last)
        return fail("aucune configuration chargée");
    const auto parsed = fw::parser::parse_file(st->last->file);
    // Racine implicite du fichier, puis modules déclarés (ordre du fichier).
    std::vector<std::string> names{std::string(fw::sema::root_name)};
    const std::function<void(const std::vector<fw::ast::Item>&)> walk = [&](const auto& items) {
        for (const auto& it : items) {
            if (const auto* r = std::get_if<fw::ast::RulesetDecl>(&it)) {
                if (!routeset)
                    names.push_back(r->name);
                walk(r->items);
            } else if (const auto* rt = std::get_if<fw::ast::RoutesetDecl>(&it); rt && routeset) {
                names.push_back(rt->name);
            }
        }
    };
    walk(parsed.file.items);
    const auto& extras = routeset ? st->extra_routesets : st->extra_rulesets;
    for (const auto& e : extras) // activés mais disparus du fichier
        if (!std::ranges::contains(names, e))
            names.push_back(e);

    std::string root;
    if (st->active)
        if (const auto rev = session->active())
            root = routeset ? rev->config.root_routeset : rev->config.root_ruleset;
    const auto compiled = compiled_modules(*session, routeset);
    // Statut (7.2) : racine / active (racine additionnelle) / héritée / bibliothèque.
    const auto status = [&](const std::string& n) -> std::pair<std::string_view, std::string_view> {
        if (n == root)
            return {"root", "racine"};
        if (std::ranges::contains(extras, n))
            return {"extra", "active"};
        if (std::ranges::contains(compiled, n))
            return {"inherited", "héritée"};
        return {"library", "bibliothèque"};
    };
    if (json) {
        Array a;
        for (const auto& n : names) {
            Object o{{"name", n}, {"status", std::string(status(n).first)}};
            if (const auto it = std::ranges::find(extras, n); it != extras.end())
                o.emplace_back("order", static_cast<std::int64_t>(it - extras.begin()) + 1);
            a.push_back(std::move(o));
        }
        print_json(Object{{routeset ? "routesets" : "rulesets", std::move(a)}});
        return exit_ok;
    }
    for (const auto& n : names) {
        const auto it = std::ranges::find(extras, n);
        std::println("{:<20} {}{}", n, status(n).second,
                     it == extras.end() ? std::string() : std::format(" (#{})", it - extras.begin() + 1));
    }
    return exit_ok;
}

int set_command(const std::string& sub, const std::string& name, const std::string& elem,
                std::optional<std::chrono::seconds> timeout) {
    const auto s = Session::open(Session::Mode::Mutating);
    if (!s)
        return fail(s.error());
    const auto rev = s->active();
    if (!rev)
        return fail(rev.error());
    const auto* set = rev->config.find_set(name);
    if (!set)
        return fail(std::format("set « {} » inconnu dans la révision active", name));
    if (!set->dynamic)
        return fail(std::format("set « {} » statique : seul un set 'dynamic' est modifiable à chaud (3.4)", name));
    const auto img = fw::compiler::compile(rev->config);
    const auto id = img.dynamic_ids.at(name);
    const auto loader = default_loader();
    std::expected<void, std::string> r;
    if (sub == "add")
        r = loader->set_add(id, set->kind, elem, timeout);
    else if (sub == "remove")
        r = loader->set_remove(id, set->kind, elem);
    else
        r = loader->set_flush(id, set->kind);
    if (!r)
        return fail(r.error());
    return exit_ok;
}

int status(bool json) {
    const auto s = Session::open(Session::Mode::ReadOnly);
    if (!s)
        return fail(s.error());
    const auto* st = &s->state;
    const auto attach = default_loader()->status();
    std::string root = "aucune";
    if (const auto rev = s->active())
        root = rev->config.root_ruleset;
    if (json) {
        Array ifaces;
        for (const auto& a : attach)
            ifaces.push_back(Object{{"iface", a.iface}, {"hook", fw::ir::to_string(a.hook)}, {"kernel", a.kernel}, {"nic", a.nic}});
        print_json(Object{{"revision", st->active}, {"generation", st->generation}, {"root", root},
                          {"interfaces", std::move(ifaces)}});
        return exit_ok;
    }
    std::println("révision {} · génération {} · root={}", st->active, st->generation, root);
    if (attach.empty()) {
        std::println("aucune interface attachée");
        return exit_ok;
    }
    std::println("\n{:<10} {:<8} chargement", "interface", "hook");
    for (const auto& a : attach)
        std::println("{:<10} {:<8} kernel: {} · nic: {}", a.iface, fw::ir::to_string(a.hook), a.kernel, a.nic);
    return exit_ok;
}

argparse::ArgumentParser& file_options(argparse::ArgumentParser& p) {
    p.add_argument("file").help("fichier .fw d'entrée");
    p.add_argument("--root").help("ruleset racine (3.4)").default_value(std::string());
    p.add_argument("--routeset").help("routeset racine (3.11)").default_value(std::string());
    p.add_argument("--script").help("script Luau d'inspection (défaut : <fichier>.luau)").default_value(std::string());
    p.add_argument("--json").help("sortie JSON versionnée").flag();
    return p;
}

} // namespace

int main(int argc, char* argv[]) {
    argparse::ArgumentParser program("lfwall", LFWALL_VERSION);
    program.add_description("Pare-feu Linux eBPF : DSL déclaratif, inspection Luau, hot-reload atomique.");

    argparse::ArgumentParser check("check", "", argparse::default_arguments::help);
    check.add_description("Compile et valide sans rien déployer");
    file_options(check);
    check.add_argument("--ir").help("afficher l'IR résolu (JSON)").flag();

    argparse::ArgumentParser load_cmd("load", "", argparse::default_arguments::help);
    load_cmd.add_description("Déploie atomiquement une configuration (nouvelle révision)");
    file_options(load_cmd);
    load_cmd.add_argument("--dry-run").help("check + diff avec la révision active").flag();
    load_cmd.add_argument("--offload").help("offload NIC (6.1)").choices("auto", "off").default_value(std::string("auto"));

    argparse::ArgumentParser reload_cmd("reload", "", argparse::default_arguments::help);
    reload_cmd.add_description("Recharge le dernier fichier chargé");

    argparse::ArgumentParser rollback_cmd("rollback", "", argparse::default_arguments::help);
    rollback_cmd.add_description("Redéploie l'IR d'une révision (défaut : précédente)");
    rollback_cmd.add_argument("revision").nargs(0, 1).scan<'u', unsigned>();

    argparse::ArgumentParser unload_cmd("unload", "", argparse::default_arguments::help);
    unload_cmd.add_description("Détache XDP/TC et libère les maps");
    unload_cmd.add_argument("--force").flag();

    argparse::ArgumentParser status_cmd("status", "", argparse::default_arguments::help);
    status_cmd.add_argument("--json").flag();

    argparse::ArgumentParser ruleset_cmd("ruleset", "", argparse::default_arguments::help);
    ruleset_cmd.add_argument("action").choices("list", "enable", "disable");
    ruleset_cmd.add_argument("name").nargs(0, 1);
    ruleset_cmd.add_argument("--json").flag();

    argparse::ArgumentParser routeset_cmd("routeset", "", argparse::default_arguments::help);
    routeset_cmd.add_argument("action").choices("list", "enable", "disable");
    routeset_cmd.add_argument("name").nargs(0, 1);
    routeset_cmd.add_argument("--json").flag();

    argparse::ArgumentParser set_cmd("set", "", argparse::default_arguments::help);
    set_cmd.add_description("Sets dynamiques (7.2)");
    set_cmd.add_argument("action").choices("add", "remove", "flush");
    set_cmd.add_argument("name");
    set_cmd.add_argument("element").nargs(0, 1);
    set_cmd.add_argument("--timeout").help("expiration automatique (ex. 30s, 5m)");

    argparse::ArgumentParser monitor_cmd("monitor", "", argparse::default_arguments::help);
    monitor_cmd.add_argument("--chain");
    monitor_cmd.add_argument("--rule");
    monitor_cmd.add_argument("--ruleset");
    monitor_cmd.add_argument("--jsonl").flag();

    argparse::ArgumentParser stats_cmd("stats", "", argparse::default_arguments::help);
    stats_cmd.add_argument("--json").flag();

    argparse::ArgumentParser version_cmd("version", "", argparse::default_arguments::help);
    version_cmd.add_argument("--json").flag();

    for (auto* sub : {&check, &load_cmd, &reload_cmd, &rollback_cmd, &unload_cmd, &status_cmd, &ruleset_cmd,
                      &routeset_cmd, &set_cmd, &monitor_cmd, &stats_cmd, &version_cmd})
        program.add_subparser(*sub);

    try {
        program.parse_args(argc, argv);
    } catch (const std::exception& e) {
        std::println(stderr, "lfwall : {}", e.what());
        std::println(stderr, "{}", program.help().str());
        return exit_usage;
    }

    const auto request_from = [](const argparse::ArgumentParser& p, bool has_offload) {
        std::error_code ec;
        const auto abs = [&](const std::string& f) { return f.empty() ? f : fs::absolute(f, ec).string(); };
        fw::daemon::LoadRequest r{
            .file = abs(p.get<std::string>("file")),
            .root = p.get<std::string>("--root"),
            .routeset = p.get<std::string>("--routeset"),
            .script = abs(p.get<std::string>("--script")),
        };
        if (has_offload)
            r.offload = p.get<std::string>("--offload") == "auto";
        return r;
    };

    try {
        if (program.is_subcommand_used(check)) {
            const auto req = request_from(check, false);
            fw::FrontendRequest fr{.file = check.get<std::string>("file"), .script = req.script};
            fr.options.root_ruleset = req.root;
            fr.options.root_routeset = req.routeset;
            const auto r = fw::run_frontend(fr);
            if (check.get<bool>("--json")) {
                Object o{{"ok", r.ok()}, {"diagnostics", diagnostics_json(r.diags)}};
                if (r.ok())
                    o.emplace_back("summary", summary_json(r));
                if (check.get<bool>("--ir"))
                    o.emplace_back("ir", fw::ir::to_json(r.config));
                print_json(std::move(o));
                return r.ok() ? exit_ok : exit_error;
            }
            print_diagnostics(r.diags);
            if (!r.ok())
                return exit_error;
            if (check.get<bool>("--ir"))
                std::println("{}", fw::ir::to_json(r.config).dump(true));
            else
                print_summary(r, fr.file);
            return exit_ok;
        }
        if (program.is_subcommand_used(load_cmd))
            return load(request_from(load_cmd, true), load_cmd.get<bool>("--dry-run"), load_cmd.get<bool>("--json"));
        if (program.is_subcommand_used(reload_cmd))
            return reload();
        if (program.is_subcommand_used(rollback_cmd)) {
            const auto rev = rollback_cmd.present<unsigned>("revision");
            return rollback(rev ? std::optional<std::uint32_t>(*rev) : std::nullopt);
        }
        if (program.is_subcommand_used(unload_cmd)) {
            auto s = Session::open(Session::Mode::Mutating);
            if (!s)
                return fail(s.error());
            if (const auto r = default_loader()->unload(unload_cmd.get<bool>("--force")); !r)
                return fail(r.error());
            s->state.active = 0;
            s->state.slots = {};
            if (const auto w = s->store.save(s->state); !w)
                return fail(w.error());
            return exit_ok;
        }
        if (program.is_subcommand_used(status_cmd))
            return status(status_cmd.get<bool>("--json"));
        for (auto [cmd, is_routeset] : {std::pair{&ruleset_cmd, false}, std::pair{&routeset_cmd, true}}) {
            if (!program.is_subcommand_used(*cmd))
                continue;
            const auto action = cmd->get<std::string>("action");
            if (action == "list")
                return list_modules(is_routeset, cmd->get<bool>("--json"));
            const auto name = cmd->present<std::string>("name");
            if (!name)
                return fail(std::format("{} {} : nom attendu", is_routeset ? "routeset" : "ruleset", action));
            return toggle_module(is_routeset, *name, action == "enable");
        }
        if (program.is_subcommand_used(set_cmd)) {
            const auto action = set_cmd.get<std::string>("action");
            const auto elem = set_cmd.present<std::string>("element");
            if (action != "flush" && !elem)
                return fail(std::format("set {} : élément attendu", action));
            std::optional<std::chrono::seconds> timeout;
            if (const auto t = set_cmd.present<std::string>("--timeout")) {
                if (action != "add")
                    return fail("--timeout ne s'applique qu'à 'set add'");
                timeout = parse_duration(*t);
                if (!timeout)
                    return fail(std::format("durée invalide : {} (ex. 30s, 5m, 1h)", *t));
            }
            return set_command(action, set_cmd.get<std::string>("name"), elem.value_or(""), timeout);
        }
        if (program.is_subcommand_used(monitor_cmd) || program.is_subcommand_used(stats_cmd)) {
            std::println(stderr, "lfwall : non implémenté — nécessite le démon slow-path (sections 5/6 de la spec à rédiger)");
            return exit_unimplemented;
        }
        if (program.is_subcommand_used(version_cmd)) {
            const auto s = Session::open(Session::Mode::ReadOnly);
            const auto rev = s ? s->state.active : 0;
            if (version_cmd.get<bool>("--json")) {
                print_json(Object{{"lfwall", LFWALL_VERSION}, {"dsl", fw::parser::max_dsl_version}, {"revision", rev}});
                return exit_ok;
            }
            std::println("lfwall {} · DSL v{} · révision déployée : {}", LFWALL_VERSION, fw::parser::max_dsl_version,
                         rev ? std::to_string(rev) : "aucune");
            return exit_ok;
        }
    } catch (const std::exception& e) {
        return fail(e.what());
    }

    std::println(stderr, "{}", program.help().str());
    return exit_usage;
}
