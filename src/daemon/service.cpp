// lfwall — service privilégié (voir service.hpp).

#include "daemon/service.hpp"

#include "compiler/maps.hpp"
#include "daemon/dns_resolver.hpp"
#include "parser/parser.hpp"

#include <unistd.h>

#include <algorithm>
#include <array>
#include <functional>
#include <map>
#include <numeric>
#include <ranges>

namespace fw::daemon {

namespace {

using fw::json::Array;
using fw::json::Object;
using fw::json::Value;

constexpr int exit_ok = 0;
constexpr int json_schema = 1;
constexpr std::string_view canary_active_err = "canary actif : exécutez 'lfwall promote' ou 'lfwall abort' d'abord";

std::string join_ifaces(const std::vector<std::string>& ifaces) {
    std::string out;
    for (std::size_t i = 0; i < ifaces.size(); ++i) {
        if (i)
            out += ", ";
        out += ifaces[i];
    }
    return out;
}

std::size_t warning_count(const fw::Diagnostics& d) {
    return static_cast<std::size_t>(std::ranges::count_if(d.all(), [](const auto& x) {
        return x.severity() == fw::Severity::Warning;
    }));
}

fw::FrontendResult compile_request(const LoadRequest& req, const State& st) {
    // Un déploiement root n'accepte que des fichiers contrôlés par root (8.2).
    fw::FrontendRequest fr{.file = req.file, .script = req.script, .trusted_files_only = ::geteuid() == 0};
    fr.options.root_ruleset = req.root;
    fr.options.root_routeset = req.routeset;
    fr.options.extra_rulesets = st.extra_rulesets;
    fr.options.extra_routesets = st.extra_routesets;
    return fw::run_frontend(fr);
}

} // namespace

// --- Output ----------------------------------------------------------------------

int Output::fail(std::string_view msg) {
    errln("lfwall : {}", msg);
    return 1;
}

void Output::print_json(Value v) {
    auto& o = v.as_object();
    o.insert(o.begin(), {"schema", json_schema});
    outln("{}", v.dump(true));
}

void print_diagnostics(Output& o, const fw::Diagnostics& d) {
    for (const auto& x : d.sorted())
        o.errln("{}", x.format());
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

// --- Résumé de `check` (7.1) ----------------------------------------------------

void print_summary(Output& o, const fw::FrontendResult& r, const std::filesystem::path& file) {
    const auto& c = r.config;
    const auto rules = std::ranges::fold_left(c.chains | std::views::transform([](const auto& ch) { return ch.rules.size(); }),
                                              std::size_t{0}, std::plus{});
    const auto img = fw::compiler::compile(c);
    o.outln("{} : valide ({} avertissement(s))", file.string(), warning_count(r.diags));
    o.outln("  racine : {} · routeset : {} · script : {}", c.root_ruleset, c.root_routeset,
            r.script_path.empty() ? "aucun" : r.script_path.string());
    o.outln("  chaînes : {} · règles : {} · routes : {} · fonctions Luau : {} · sets : {}", c.chains.size(), rules,
            c.routes.size(), c.inspect_functions().size(), c.sets.size());
    for (std::size_t i = 0; i < c.chains.size(); ++i) {
        const auto& ch = c.chains[i];
        const auto& ci = img.chains[i];
        o.outln("  {:<10} {:<8} {:>4} règles  policy {:<7}  offload : préfixe {}/{} (éligibles {})",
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

// --- Service ---------------------------------------------------------------------

// Contexte d'une commande : store, état chargé et, pour une commande mutante,
// le verrou du répertoire d'état (deux `load` concurrents ne s'entrelacent
// jamais : numéros de révision et bascules de génération restent cohérents).
struct Service::Session {
    Store store;
    State state;
    std::optional<fw::Fd> lock;

    enum class Mode { ReadOnly, Mutating };

    static std::expected<Session, std::string> open(const std::filesystem::path& dir, Mode mode) {
        Session s{.store = Store{dir}};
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

    [[nodiscard]] std::expected<Revision, std::string> active() const {
        if (!state.active)
            return std::unexpected(std::string("aucune configuration déployée"));
        return store.revision(state.active);
    }
};

Service::Service(ServicePaths paths) : paths_(std::move(paths)) {}

std::unique_ptr<Loader> Service::loader() const {
    return make_loader(paths_.bpf_object_elf, paths_.pin_dir, paths_.state_dir);
}

// Replay persisted dynamic set CIDR/port entries into BPF maps (M7.3, SPEC 10.3).
// Prunes expired entries (including expired domains) from disk; never resurrects
// timed-out elements.
// O14: domain resolution (both IR-declared `set.domains` and persisted
// `domain:<host>` entries) is handled asynchronously by `DnsRefresher` so
// `lfwall load` / `reload` / boot never stalls the control thread on DNS I/O.
void replay_persisted_dyn_sets(const Store& store, const fw::ir::Config& cfg,
                               const fw::compiler::MapImage& img, Loader& ld) {
    auto persisted = store.dyn_sets();
    if (!persisted || persisted->empty())
        return;
    const auto now_s = std::chrono::duration_cast<std::chrono::seconds>(
                           std::chrono::system_clock::now().time_since_epoch())
                           .count();
    const std::uint64_t now = now_s > 0 ? static_cast<std::uint64_t>(now_s) : 0;
    bool pruned = false;
    for (auto it = persisted->begin(); it != persisted->end();) {
        const std::size_t before = it->second.size();
        std::erase_if(it->second, [&](const DynSetEntry& e) { return e.expires_at != 0 && e.expires_at <= now; });
        if (it->second.size() != before)
            pruned = true;
        if (it->second.empty()) {
            it = persisted->erase(it);
            pruned = true;
            continue;
        }
        if (const auto id_it = img.dynamic_ids.find(it->first); id_it != img.dynamic_ids.end()) {
            if (const auto* set = cfg.find_set(it->first); set && set->dynamic) {
                for (const auto& e : it->second) {
                    if (is_domain_elem(e.elem))
                        continue; // resolved asynchronously by DnsRefresher (O14)
                    std::optional<std::chrono::seconds> rem;
                    if (e.expires_at != 0)
                        rem = std::chrono::seconds(e.expires_at - now);
                    (void)ld.set_add(id_it->second, set->kind, e.elem, rem);
                }
            }
        }
        ++it;
    }
    if (pruned)
        (void)store.save_dyn_sets(*persisted);
}

// Déploie un IR déjà validé ; met à jour l'état. `record` : nouvelle révision.
// M13 + O12: persist the new revision JSON BEFORE flipping the kernel so a
// disk-full error fails cleanly before touching the dataplane; if saving
// state.json still fails after the swap, roll back the kernel immediately so
// the kernel never outruns state.json.
int Service::deploy(Session& s, const fw::ir::Config& cfg, const LoadRequest& req, bool record, Output& o,
                    std::uint32_t rollback_to) {
    const std::uint32_t prev_active = s.state.active;
    const std::uint32_t prev_gen = s.state.generation;
    std::optional<Revision> recorded;
    if (record) {
        auto rev = s.store.add(req, cfg);
        if (!rev)
            return o.fail(rev.error());
        recorded = std::move(*rev);
    }
    const auto img = fw::compiler::compile(cfg);
    const auto ld = loader();
    const auto gen = ld->deploy(img, {.offload = req.offload});
    if (!gen) {
        if (recorded) {
            std::error_code ec;
            std::filesystem::remove(s.store.dir() / "revisions" / std::format("{:06}.json", recorded->number), ec);
        }
        return o.fail(gen.error());
    }
    replay_persisted_dyn_sets(s.store, cfg, img, *ld);
    auto& st = s.state;
    const auto next_active = recorded ? recorded->number : rollback_to;
    State next_state = st;
    if (recorded) {
        next_state.active = recorded->number;
        next_state.last = req;
    } else {
        next_state.active = rollback_to;
    }
    next_state.generation = *gen;
    next_state.slots[*gen % next_state.slots.size()] = next_active;
    if (const auto w = s.store.save(next_state); !w) {
        std::string err = w.error();
        if (prev_active != 0) {
            if (auto rb = ld->switch_to(prev_gen); !rb)
                err += std::format(" ; rollback noyau vers la génération {} impossible : {}", prev_gen, rb.error());
            else
                err += std::format(" ; rollback noyau vers la génération {} effectué", prev_gen);
        }
        return o.fail(err);
    }
    st = std::move(next_state);
    if (recorded)
        o.outln("révision {} déployée · génération {}", recorded->number, *gen);
    else
        o.outln("révision {} redéployée · génération {}", rollback_to, *gen);
    std::vector<std::uint32_t> protect{st.active, st.slots[0], st.slots[1]};
    if (st.canary)
        protect.push_back(st.canary->revision);
    s.store.prune(max_revisions, protect);
    return exit_ok;
}

int Service::deploy_canary(Session& s, const fw::ir::Config& cfg, const LoadRequest& req,
                           const std::vector<std::string>& only_ifaces, Output& o) {
    auto rev = s.store.add(req, cfg);
    if (!rev)
        return o.fail(rev.error());
    const auto img = fw::compiler::compile(cfg);
    const auto ld = loader();
    const auto gen = ld->deploy(img, {.offload = req.offload, .only_ifaces = only_ifaces});
    if (!gen) {
        std::error_code ec;
        std::filesystem::remove(s.store.dir() / "revisions" / std::format("{:06}.json", rev->number), ec);
        return o.fail(gen.error());
    }
    replay_persisted_dyn_sets(s.store, cfg, img, *ld);
    State next_state = s.state;
    next_state.slots[*gen % next_state.slots.size()] = rev->number;
    next_state.canary = CanaryState{
        .revision = rev->number,
        .generation = *gen,
        .ifaces = only_ifaces,
        .request = req,
    };
    if (const auto w = s.store.save(next_state); !w) {
        std::string err = w.error();
        std::optional<fw::compiler::MapImage> prod_img;
        if (s.state.active != 0)
            if (const auto prod_rev = s.store.revision(s.state.active))
                prod_img = fw::compiler::compile(prod_rev->config);
        if (auto ab = ld->abort_canary(*gen, prod_img ? &*prod_img : nullptr); !ab)
            err += std::format(" ; annulation noyau du canary impossible : {}", ab.error());
        else
            err += " ; annulation noyau du canary effectuée";
        return o.fail(err);
    }
    s.state = std::move(next_state);
    o.outln("canary révision {} déployé · génération {} · interfaces : {}", rev->number, *gen, join_ifaces(only_ifaces));
    const std::array protect{s.state.active, s.state.slots[0], s.state.slots[1], rev->number};
    s.store.prune(max_revisions, protect);
    return exit_ok;
}

int Service::load(const LoadRequest& req, bool dry_run, bool json, Output& o,
                  const std::vector<std::string>& only_ifaces) {
    auto s = Session::open(paths_.state_dir, dry_run ? Session::Mode::ReadOnly : Session::Mode::Mutating);
    if (!s)
        return o.fail(s.error());
    if (!dry_run && s->state.canary.has_value())
        return o.fail(canary_active_err);
    const auto r = compile_request(req, s->state);
    print_diagnostics(o, r.diags);
    if (!r.ok())
        return 1;
    if (!dry_run) {
        if (!only_ifaces.empty())
            return deploy_canary(*s, r.config, req, only_ifaces, o);
        return deploy(*s, r.config, req, true, o);
    }

    Diff d;
    if (s->state.active) {
        const auto active = s->active();
        if (!active)
            return o.fail(active.error());
        d = diff(active->config, r.config);
    } else {
        d = diff({}, r.config);
    }
    const auto active_rev = s->state.active;
    if (json) {
        const auto list = [](const std::vector<std::string>& v) {
            return v | std::views::transform([](const auto& x) { return Value(x); }) | std::ranges::to<Array>();
        };
        o.print_json(Object{{"active", active_rev}, {"added", list(d.added)}, {"removed", list(d.removed)},
                            {"changed", list(d.changed)}});
        return exit_ok;
    }
    o.outln("dry-run : comparaison avec la révision {}", active_rev ? std::to_string(active_rev) : "(aucune)");
    for (const auto& x : d.added) o.outln("  + {}", x);
    for (const auto& x : d.removed) o.outln("  - {}", x);
    for (const auto& x : d.changed) o.outln("  ~ {}", x);
    if (d.empty())
        o.outln("  aucun changement");
    return exit_ok;
}

int Service::reload(Output& o) {
    auto s = Session::open(paths_.state_dir, Session::Mode::ReadOnly);
    if (!s)
        return o.fail(s.error());
    if (s->state.canary.has_value())
        return o.fail(canary_active_err);
    if (!s->state.last)
        return o.fail("aucune configuration chargée : utilisez 'lfwall load'");
    const auto req = *s->state.last;
    return load(req, false, false, o); // reprend le verrou lui-même
}

int Service::rollback(std::optional<std::uint32_t> target, Output& o) {
    auto s = Session::open(paths_.state_dir, Session::Mode::Mutating);
    if (!s)
        return o.fail(s.error());
    auto& st = s->state;
    if (st.canary.has_value())
        return o.fail(canary_active_err);
    if (!target) {
        const auto revs = s->store.revisions();
        const auto it = std::ranges::lower_bound(revs, st.active);
        if (it == revs.begin())
            return o.fail("aucune révision antérieure à la révision active");
        target = *std::prev(it);
    }
    if (*target == st.active) {
        o.outln("révision {} déjà active", *target);
        return exit_ok;
    }

    // Révision encore en place dans l'autre slot : simple bascule (5.1).
    const std::uint32_t other = 1 - st.generation % 2;
    if (st.slots[other] == *target && loader()->switch_to(other)) {
        st.active = *target;
        st.generation = other;
        if (const auto w = s->store.save(st); !w)
            return o.fail(w.error());
        o.outln("révision {} réactivée · génération {} (bascule)", *target, other);
        return exit_ok;
    }
    // Sinon (ou slot inutilisable) : redéploiement complet de l'IR stocké —
    // jamais de relecture des `.fw` (3.4).
    const auto rev = s->store.revision(*target);
    if (!rev)
        return o.fail(rev.error());
    return deploy(*s, rev->config, rev->request, false, o, *target);
}

int Service::promote(Output& o) {
    auto s = Session::open(paths_.state_dir, Session::Mode::Mutating);
    if (!s)
        return o.fail(s.error());
    if (!s->state.canary.has_value())
        return o.fail("aucun canary actif");
    const CanaryState canary = *s->state.canary;
    const auto rev = s->store.revision(canary.revision);
    if (!rev)
        return o.fail(rev.error());
    const auto img = fw::compiler::compile(rev->config);
    const auto ld = loader();
    if (auto r = ld->promote(canary.generation, img); !r)
        return o.fail(r.error());
    replay_persisted_dyn_sets(s->store, rev->config, img, *ld);
    const std::uint32_t prev_active = s->state.active;
    const std::uint32_t prev_gen = s->state.generation;
    State next_state = s->state;
    next_state.active = canary.revision;
    next_state.generation = canary.generation;
    next_state.slots[canary.generation % next_state.slots.size()] = canary.revision;
    next_state.last = canary.request;
    next_state.canary.reset();
    if (const auto w = s->store.save(next_state); !w) {
        std::string err = w.error();
        if (prev_active != 0) {
            if (auto rb = ld->switch_to(prev_gen); !rb)
                err += std::format(" ; rollback noyau vers la génération {} impossible : {}", prev_gen, rb.error());
            else
                err += std::format(" ; rollback noyau vers la génération {} effectué", prev_gen);
        }
        return o.fail(err);
    }
    s->state = std::move(next_state);
    o.outln("canary révision {} promu · génération {}", canary.revision, canary.generation);
    const std::array protect{s->state.active, s->state.slots[0], s->state.slots[1]};
    s->store.prune(max_revisions, protect);
    return exit_ok;
}

int Service::abort_canary(Output& o) {
    auto s = Session::open(paths_.state_dir, Session::Mode::Mutating);
    if (!s)
        return o.fail(s.error());
    if (!s->state.canary.has_value())
        return o.fail("aucun canary actif");
    const CanaryState canary = *s->state.canary;
    std::optional<fw::compiler::MapImage> prod_img;
    if (s->state.active != 0) {
        if (const auto prod_rev = s->store.revision(s->state.active))
            prod_img = fw::compiler::compile(prod_rev->config);
    }
    const auto ld = loader();
    if (auto r = ld->abort_canary(canary.generation, prod_img ? &*prod_img : nullptr); !r)
        return o.fail(r.error());
    s->state.slots[canary.generation % s->state.slots.size()] = 0;
    s->state.canary.reset();
    if (const auto w = s->store.save(s->state); !w)
        return o.fail(w.error());
    o.outln("canary révision {} annulé · retour sur la révision {} (génération {})", canary.revision, s->state.active,
            s->state.generation);
    return exit_ok;
}

int Service::unload(bool force, Output& o) {
    auto s = Session::open(paths_.state_dir, Session::Mode::Mutating);
    if (!s)
        return o.fail(s.error());
    if (const auto r = loader()->unload(force); !r)
        return o.fail(r.error());
    s->state.active = 0;
    s->state.slots = {};
    s->state.canary.reset();
    if (const auto w = s->store.save(s->state); !w)
        return o.fail(w.error());
    return exit_ok;
}

// Modules compilés dans la révision active (linéarisation, racines
// additionnelles comprises) ; vide si aucune.
std::vector<std::string> Service::compiled_modules(const Session& s, bool routeset) {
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
int Service::toggle_module(bool routeset, const std::string& name, bool enable, Output& o) {
    auto s = Session::open(paths_.state_dir, Session::Mode::Mutating);
    if (!s)
        return o.fail(s.error());
    auto& st = s->state;
    if (st.canary.has_value())
        return o.fail(canary_active_err);
    if (!st.last)
        return o.fail("aucune configuration chargée");
    const std::string_view kind = routeset ? "routeset" : "ruleset";
    auto& extras = routeset ? st.extra_routesets : st.extra_rulesets;
    const bool is_extra = std::ranges::contains(extras, name);
    const auto compiled = compiled_modules(*s, routeset);

    if (enable) {
        if (is_extra) {
            o.outln("{} « {} » déjà actif", kind, name);
            return exit_ok; // idempotent (7)
        }
        if (std::ranges::contains(compiled, name)) {
            o.outln("{} « {} » déjà atteint (racine ou héritage) : sans effet", kind, name);
            return exit_ok;
        }
        extras.push_back(name);
    } else {
        if (!is_extra) {
            if (std::ranges::contains(compiled, name))
                return o.fail(std::format("{} « {} » n'est pas une racine additionnelle (racine principale ou "
                                          "module hérité) : non désactivable",
                                          kind, name));
            o.outln("{} « {} » déjà inactif", kind, name);
            return exit_ok;
        }
        std::erase(extras, name);
    }

    const auto req = *st.last;
    const auto r = compile_request(req, st);
    print_diagnostics(o, r.diags);
    if (!r.ok())
        return 1;
    if (!enable && std::ranges::contains(routeset ? r.config.routesets : r.config.rulesets, name))
        return o.fail(std::format("{} « {} » reste atteint par héritage depuis une racine active : non désactivable",
                                  kind, name));
    return deploy(*s, r.config, req, true, o);
}

int Service::list_modules(bool routeset, bool json, Output& o) {
    auto session = Session::open(paths_.state_dir, Session::Mode::ReadOnly);
    if (!session)
        return o.fail(session.error());
    const auto* st = &session->state;
    if (!st->last)
        return o.fail("aucune configuration chargée");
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
            Object obj{{"name", n}, {"status", std::string(status(n).first)}};
            if (const auto it = std::ranges::find(extras, n); it != extras.end())
                obj.emplace_back("order", static_cast<std::int64_t>(it - extras.begin()) + 1);
            a.push_back(std::move(obj));
        }
        o.print_json(Object{{routeset ? "routesets" : "rulesets", std::move(a)}});
        return exit_ok;
    }
    for (const auto& n : names) {
        const auto it = std::ranges::find(extras, n);
        o.outln("{:<20} {}{}", n, status(n).second,
                it == extras.end() ? std::string() : std::format(" (#{})", it - extras.begin() + 1));
    }
    return exit_ok;
}

int Service::set_command(const std::string& sub, const std::string& name, const std::string& elem,
                         std::optional<std::chrono::seconds> timeout, Output& o) {
    const auto s = Session::open(paths_.state_dir, Session::Mode::Mutating);
    if (!s)
        return o.fail(s.error());
    const auto rev = s->active();
    if (!rev)
        return o.fail(rev.error());
    const auto* set = rev->config.find_set(name);
    if (!set)
        return o.fail(std::format("set « {} » inconnu dans la révision active", name));
    if (!set->dynamic)
        return o.fail(std::format("set « {} » statique : seul un set 'dynamic' est modifiable à chaud (3.4)", name));
    const auto img = fw::compiler::compile(rev->config);
    const auto id = img.dynamic_ids.at(name);
    const auto ld = loader();
    if (sub != "flush" && is_domain_elem(elem)) {
        if (set->kind != fw::ir::SetKind::Cidr)
            return o.fail(std::format("set « {} » : les domaines ne s'appliquent qu'aux sets CIDR", name));
        const auto host = parse_domain_elem(elem);
        if (!host)
            return o.fail(std::format("nom de domaine invalide : « {} »", elem));
        const auto canon = std::format("domain:{}", *host);
        if (sub == "add") {
            if (auto sr = sync_domain_into_set(paths_.pin_dir, id, *host, timeout); !sr)
                return o.fail(sr.error());
            if (auto p = s->store.dyn_set_add(name, set->kind, canon, timeout); !p)
                return o.fail(p.error());
        } else {
            if (auto p = s->store.dyn_set_remove(name, set->kind, canon); !p)
                return o.fail(p.error());
            // Remove currently resolved IPs immediately (DnsRefresher also reconciles).
            const auto res = resolve_domain(*host);
            for (const auto& c : res.cidrs)
                (void)ld->set_remove(id, set->kind, c.to_string());
        }
        return exit_ok;
    }
    std::expected<void, std::string> r;
    if (sub == "add")
        r = ld->set_add(id, set->kind, elem, timeout);
    else if (sub == "remove")
        r = ld->set_remove(id, set->kind, elem);
    else
        r = ld->set_flush(id, set->kind);
    if (!r)
        return o.fail(r.error());
    // M7.3 (SPEC 10.3): persist dynamic set mutations across daemon restarts.
    std::expected<void, std::string> p;
    if (sub == "add")
        p = s->store.dyn_set_add(name, set->kind, elem, timeout);
    else if (sub == "remove")
        p = s->store.dyn_set_remove(name, set->kind, elem);
    else
        p = s->store.dyn_set_flush(name);
    if (!p)
        return o.fail(p.error());
    return exit_ok;
}

void Service::restore_dyn_sets_on_boot() {
    auto s = Session::open(paths_.state_dir, Session::Mode::Mutating);
    if (!s || !s->state.active)
        return;
    const auto rev = s->active();
    if (!rev)
        return;
    const auto img = fw::compiler::compile(rev->config);
    if (img.dynamic_ids.empty())
        return;
    const auto ld = loader();
    replay_persisted_dyn_sets(s->store, rev->config, img, *ld);
}

int Service::status(bool json, Output& o) {
    const auto s = Session::open(paths_.state_dir, Session::Mode::ReadOnly);
    if (!s)
        return o.fail(s.error());
    const auto* st = &s->state;
    const auto attach = loader()->status();
    std::string root = "aucune";
    if (const auto rev = s->active())
        root = rev->config.root_ruleset;
    if (json) {
        Array ifaces;
        for (const auto& a : attach)
            ifaces.push_back(Object{{"iface", a.iface}, {"hook", fw::ir::to_string(a.hook)}, {"kernel", a.kernel}, {"nic", a.nic}});
        Value canary_val(nullptr);
        if (st->canary) {
            Array cif;
            for (const auto& name : st->canary->ifaces)
                cif.emplace_back(name);
            canary_val = Object{
                {"revision", st->canary->revision},
                {"generation", st->canary->generation},
                {"ifaces", std::move(cif)},
            };
        }
        o.print_json(Object{{"revision", st->active}, {"generation", st->generation}, {"root", root},
                            {"canary", std::move(canary_val)}, {"interfaces", std::move(ifaces)}});
        return exit_ok;
    }
    o.outln("révision {} · génération {} · root={}", st->active, st->generation, root);
    if (st->canary) {
        o.outln("canary : révision {} · génération {} · interfaces=[{}]", st->canary->revision, st->canary->generation,
                join_ifaces(st->canary->ifaces));
    }
    if (attach.empty()) {
        o.outln("aucune interface attachée");
        return exit_ok;
    }
    o.outln("\n{:<10} {:<8} chargement", "interface", "hook");
    for (const auto& a : attach)
        o.outln("{:<10} {:<8} kernel: {} · nic: {}", a.iface, fw::ir::to_string(a.hook), a.kernel, a.nic);
    return exit_ok;
}

// M4.1 : `stats` — compteurs noyau (somme per-CPU), rule_id résolu en nom via
// l'IR de la révision active ; id >= LFW_POLICY_ID_BASE = policy de chaîne
// (base + index de la chaîne dans l'IR, cf. compiler/maps.cpp).
// 7.3 : les compteurs hors règles/policies (hits de cache, remontées,
// redirections par route) portent les ids de la plage LFW_STAT_ID_BASE
// (xdp/abi.h) et sont rendus séparément — `counters` reste exactement
// « compteurs par règle/chaîne et hits de policy ».
int Service::stats(bool json, Output& o, bool prom) {
    if (json && prom)
        return o.fail("--json et --prom sont mutuellement exclusifs");
    const auto s = Session::open(paths_.state_dir, Session::Mode::ReadOnly);
    if (!s)
        return o.fail(s.error());
    const auto snap = loader()->read_stats();
    if (!snap)
        return o.fail(snap.error());

    // id → libellé, depuis la révision active (jamais de relecture des .fw).
    std::map<std::uint32_t, std::string> labels;
    std::map<std::uint32_t, std::string> route_names; // route_id → nom (3.11)
    if (const auto rev = s->active()) {
        for (std::size_t ci = 0; ci < rev->config.chains.size(); ++ci) {
            const auto& ch = rev->config.chains[ci];
            labels[LFW_POLICY_ID_BASE + static_cast<std::uint32_t>(ci)] = std::format("policy {}", ch.name);
            for (const auto& r : ch.rules)
                labels[r.id] = std::format("{} « {} »", ch.name, r.name);
        }
        for (const auto& r : rev->config.routes)
            route_names[r.id] = r.name;
    }

    // Répartition par famille (7.3) : une clé absente de la map vaut zéro.
    std::vector<const StatCounter*> per_rule;
    std::vector<const StatCounter*> redirects;
    const StatCounter* cache_hits = nullptr;
    const StatCounter* uploads = nullptr;
    for (const auto& c : snap->counters) {
        if (c.id == LFW_STAT_CACHE_HIT)
            cache_hits = &c;
        else if (c.id == LFW_STAT_UPLOAD)
            uploads = &c;
        else if (c.id >= LFW_STAT_REDIRECT_BASE)
            redirects.push_back(&c);
        else
            per_rule.push_back(&c);
    }
    const StatCounter zero{};
    const StatCounter& cache = cache_hits ? *cache_hits : zero;
    const StatCounter& upload = uploads ? *uploads : zero;

    if (json) {
        Array counters;
        for (const auto* c : per_rule) {
            const auto it = labels.find(c->id);
            counters.push_back(Object{{"id", c->id},
                                      {"label", it != labels.end() ? Value(it->second) : Value(nullptr)},
                                      {"packets", c->packets},
                                      {"bytes", c->bytes}});
        }
        Array redirs;
        for (const auto* c : redirects) {
            const auto route_id = c->id - LFW_STAT_REDIRECT_BASE;
            const auto it = route_names.find(route_id);
            redirs.push_back(Object{{"route_id", route_id},
                                    {"route", it != route_names.end() ? Value(it->second) : Value(nullptr)},
                                    {"packets", c->packets},
                                    {"bytes", c->bytes}});
        }
        o.print_json(Object{{"counters", std::move(counters)},
                            {"cache_hits", Object{{"packets", cache.packets}, {"bytes", cache.bytes}}},
                            {"uploads", Object{{"packets", upload.packets}, {"bytes", upload.bytes}}},
                            {"redirects", std::move(redirs)},
                            {"ring_drops", snap->ring_drops}});
        return exit_ok;
    }
    if (prom) {
        const auto esc_prom = [](std::string_view sv) {
            std::string out;
            out.reserve(sv.size());
            for (const char ch : sv) {
                if (ch == '\\')
                    out += "\\\\";
                else if (ch == '"')
                    out += "\\\"";
                else if (ch == '\n')
                    out += "\\n";
                else
                    out.push_back(ch);
            }
            return out;
        };

        o.outln("# HELP lfwall_rule_packets_total Packets matched per rule or chain policy.");
        o.outln("# TYPE lfwall_rule_packets_total counter");
        for (const auto* c : per_rule) {
            const auto it = labels.find(c->id);
            const std::string_view lbl = it != labels.end() ? std::string_view(it->second) : "?";
            o.outln("lfwall_rule_packets_total{{id=\"{}\",label=\"{}\"}} {}", c->id, esc_prom(lbl), c->packets);
        }

        o.outln("# HELP lfwall_rule_bytes_total Bytes matched per rule or chain policy.");
        o.outln("# TYPE lfwall_rule_bytes_total counter");
        for (const auto* c : per_rule) {
            const auto it = labels.find(c->id);
            const std::string_view lbl = it != labels.end() ? std::string_view(it->second) : "?";
            o.outln("lfwall_rule_bytes_total{{id=\"{}\",label=\"{}\"}} {}", c->id, esc_prom(lbl), c->bytes);
        }

        o.outln("# HELP lfwall_cache_hits_packets_total Packets served from the inspect verdict cache.");
        o.outln("# TYPE lfwall_cache_hits_packets_total counter");
        o.outln("lfwall_cache_hits_packets_total {}", cache.packets);

        o.outln("# HELP lfwall_cache_hits_bytes_total Bytes served from the inspect verdict cache.");
        o.outln("# TYPE lfwall_cache_hits_bytes_total counter");
        o.outln("lfwall_cache_hits_bytes_total {}", cache.bytes);

        o.outln("# HELP lfwall_inspect_uploads_packets_total Packets uploaded to slow-path inspection.");
        o.outln("# TYPE lfwall_inspect_uploads_packets_total counter");
        o.outln("lfwall_inspect_uploads_packets_total {}", upload.packets);

        o.outln("# HELP lfwall_inspect_uploads_bytes_total Bytes uploaded to slow-path inspection.");
        o.outln("# TYPE lfwall_inspect_uploads_bytes_total counter");
        o.outln("lfwall_inspect_uploads_bytes_total {}", upload.bytes);

        o.outln("# HELP lfwall_route_redirects_packets_total Packets redirected per route.");
        o.outln("# TYPE lfwall_route_redirects_packets_total counter");
        for (const auto* c : redirects) {
            const auto route_id = c->id - LFW_STAT_REDIRECT_BASE;
            const auto it = route_names.find(route_id);
            const std::string_view rname = it != route_names.end() ? std::string_view(it->second) : "?";
            o.outln("lfwall_route_redirects_packets_total{{route_id=\"{}\",route=\"{}\"}} {}", route_id,
                    esc_prom(rname), c->packets);
        }

        o.outln("# HELP lfwall_route_redirects_bytes_total Bytes redirected per route.");
        o.outln("# TYPE lfwall_route_redirects_bytes_total counter");
        for (const auto* c : redirects) {
            const auto route_id = c->id - LFW_STAT_REDIRECT_BASE;
            const auto it = route_names.find(route_id);
            const std::string_view rname = it != route_names.end() ? std::string_view(it->second) : "?";
            o.outln("lfwall_route_redirects_bytes_total{{route_id=\"{}\",route=\"{}\"}} {}", route_id,
                    esc_prom(rname), c->bytes);
        }

        o.outln("# HELP lfwall_ring_drops_total Events dropped by the kernel ring buffer.");
        o.outln("# TYPE lfwall_ring_drops_total counter");
        o.outln("lfwall_ring_drops_total {}", snap->ring_drops);
        return exit_ok;
    }
    if (per_rule.empty())
        o.outln("aucun compteur (aucun paquet traité depuis le déploiement)");
    for (const auto* c : per_rule) {
        const auto it = labels.find(c->id);
        o.outln("{:>10}  {:<40} paquets={} octets={}", c->id, it != labels.end() ? it->second : "?", c->packets,
                c->bytes);
    }
    o.outln("hits de cache : {} (octets={})", cache.packets, cache.bytes);
    o.outln("remontées inspect : {} (octets={})", upload.packets, upload.bytes);
    if (!redirects.empty()) {
        o.outln("redirections par route :");
        for (const auto* c : redirects) {
            const auto route_id = c->id - LFW_STAT_REDIRECT_BASE;
            const auto it = route_names.find(route_id);
            o.outln("{:>10}  {:<40} paquets={} octets={}", route_id,
                    it != route_names.end() ? std::format("route « {} »", it->second) : std::string("route ?"),
                    c->packets, c->bytes);
        }
    }
    o.outln("pertes du ring d'événements : {}", snap->ring_drops);
    return exit_ok;
}

int Service::flows(const bool json, const bool nat_only, const std::string& filter_proto, Output& o) {
    using namespace fw::json;
    const auto proto_name = [](std::uint8_t p) -> std::string {
        switch (p) {
        case 6: return "tcp";
        case 17: return "udp";
        case 1: return "icmp";
        case 58: return "icmpv6";
        case 132: return "sctp";
        default: return std::to_string(p);
        }
    };
    const auto snap = loader()->read_flows();
    if (!snap)
        return o.fail(snap.error());

    std::vector<const FlowEntry*> filtered;
    filtered.reserve(snap->size());
    for (const auto& f : *snap) {
        if (nat_only && !f.nat)
            continue;
        if (!filter_proto.empty() && proto_name(f.proto) != filter_proto)
            continue;
        filtered.push_back(&f);
    }

    if (json) {
        Array arr;
        for (const auto* f : filtered) {
            Object ob{
                {"family", f->family},
                {"proto", proto_name(f->proto)},
                {"src", f->src},
                {"sport", f->sport},
                {"dst", f->dst},
                {"dport", f->dport},
                {"state", f->state},
                {"ttl_s", f->ttl_s},
                {"timeout_s", f->timeout_s},
                {"nat", f->nat},
            };
            if (f->nat) {
                ob.emplace_back("nat_src", f->nat_src);
                ob.emplace_back("nat_sport", f->nat_sport);
            }
            arr.push_back(std::move(ob));
        }
        o.print_json(Object{{"flows", std::move(arr)}, {"count", filtered.size()}});
        return exit_ok;
    }

    if (filtered.empty()) {
        o.outln("no active flows");
        return exit_ok;
    }
    for (const auto* f : filtered) {
        if (f->nat) {
            o.outln("{:<6} {}:{} -> {}:{}  state={:<11} ttl={}s/{}s  nat={}:{}", proto_name(f->proto), f->src,
                    f->sport, f->dst, f->dport, f->state, f->ttl_s, f->timeout_s, f->nat_src, f->nat_sport);
        } else {
            o.outln("{:<6} {}:{} -> {}:{}  state={:<11} ttl={}s/{}s", proto_name(f->proto), f->src, f->sport,
                    f->dst, f->dport, f->state, f->ttl_s, f->timeout_s);
        }
    }
    return exit_ok;
}

} // namespace fw::daemon
