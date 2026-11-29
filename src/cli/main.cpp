// lfwall — CLI (section 7).
//
// Codes de sortie : 0 succès ; 1 erreur (diagnostics sur stderr au format
// `fichier:ligne:col — code — message`) ; 2 usage ; 3 non implémenté.
//
// Client mince de `lfwalld` : toute commande privilégiée passe par le socket
// (LFWALL_SOCKET, défaut /run/lfwall.sock). Seul `check` s'exécute localement.

#include "common/parse.hpp"
#include "compiler/maps.hpp"
#include "common/json.hpp"
#include "daemon/control.hpp"
#include "daemon/service.hpp"
#include "frontend.hpp"
#include "parser/parser.hpp"

#include <argparse/argparse.hpp>

#include <algorithm>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <print>
#include <ranges>
#include <vector>

namespace {

namespace fs = std::filesystem;
using fw::daemon::Cmd;
using fw::daemon::Output;
using fw::daemon::Request;
using fw::json::Object;

constexpr int exit_ok = 0, exit_error = 1, exit_usage = 2, exit_unimplemented = 3;

// Vide le puits sur stdout/stderr (les chaînes contiennent déjà leurs sauts de
// ligne : aucun ajout) et renvoie le code de sortie.
int finish(const Output& o, int code) {
    std::print("{}", o.out);
    std::fflush(stdout);
    std::print(stderr, "{}", o.err);
    std::fflush(stderr);
    return code;
}

std::string socket_path() {
    const char* e = std::getenv("LFWALL_SOCKET");
    return e && *e ? e : "/run/lfwall.sock";
}

// Envoie la commande au démon ; les octets stdout/stderr reçus sont déjà
// finaux (aucun saut de ligne ajouté). Démon injoignable → code 1.
int run_remote(const Request& req) {
    const auto sock = socket_path();
    const auto res = fw::daemon::send_command(sock, req);
    if (!res) {
        // send_command contextualise déjà l'erreur (chemin du socket compris).
        std::print(stderr, "lfwall : {}\n", res.error());
        return exit_error;
    }
    std::print("{}", res->out);
    std::fflush(stdout);
    std::print(stderr, "{}", res->err);
    std::fflush(stderr);
    return res->exit;
}

std::optional<std::chrono::seconds> parse_duration(std::string_view s) {
    return fw::parse_duration_s(s).transform([](std::uint64_t v) { return std::chrono::seconds(v); });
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
    load_cmd.add_argument("--only")
        .help("déploiement canary sur les interfaces indiquées (répétable ou séparées par des virgules)")
        .default_value(std::vector<std::string>{})
        .append();

    argparse::ArgumentParser promote_cmd("promote", "", argparse::default_arguments::help);
    promote_cmd.add_description("Promeut le canary actif sur toutes les interfaces (10.5)");

    argparse::ArgumentParser abort_cmd("abort", "", argparse::default_arguments::help);
    abort_cmd.add_description("Annule le canary actif et restaure la production (10.5)");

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
    set_cmd.add_description("Sets dynamiques (7.2, 10.3)");
    set_cmd.add_argument("action").choices("add", "remove", "flush");
    set_cmd.add_argument("name");
    set_cmd.add_argument("element").nargs(0, 2);
    set_cmd.add_argument("--timeout").help("expiration automatique (ex. 30s, 5m)");

    argparse::ArgumentParser monitor_cmd("monitor", "", argparse::default_arguments::help);
    monitor_cmd.add_description("Stream les événements de log du pare-feu (M4.1)");
    monitor_cmd.add_argument("--chain");
    monitor_cmd.add_argument("--rule");
    monitor_cmd.add_argument("--ruleset");
    monitor_cmd.add_argument("--max").scan<'i', unsigned>().help("arrêt après N événements");
    monitor_cmd.add_argument("--idle").scan<'i', unsigned>().help("arrêt après S secondes sans événement");
    monitor_cmd.add_argument("--jsonl").flag();

    argparse::ArgumentParser stats_cmd("stats", "", argparse::default_arguments::help);
    stats_cmd.add_argument("--json").flag();
    stats_cmd.add_argument("--prom").help("format texte Prometheus (10.6)").flag();

    argparse::ArgumentParser flows_cmd("flows", "", argparse::default_arguments::help);
    flows_cmd.add_description("List active conntrack flows and remaining TTLs (SPEC 10.6)");
    flows_cmd.add_argument("--json").flag();
    flows_cmd.add_argument("--nat").help("show only NAT-translated flows").flag();
    flows_cmd.add_argument("--proto").help("filter by protocol (tcp, udp, icmp, icmpv6)");

    argparse::ArgumentParser version_cmd("version", "", argparse::default_arguments::help);
    version_cmd.add_argument("--json").flag();

    for (auto* sub : {&check, &load_cmd, &promote_cmd, &abort_cmd, &reload_cmd, &rollback_cmd, &unload_cmd,
                      &status_cmd, &ruleset_cmd, &routeset_cmd, &set_cmd, &monitor_cmd, &stats_cmd, &flows_cmd,
                      &version_cmd})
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

    Output o;
    try {
        if (program.is_subcommand_used(check)) {
            const auto req = request_from(check, false);
            fw::FrontendRequest fr{.file = check.get<std::string>("file"), .script = req.script};
            fr.options.root_ruleset = req.root;
            fr.options.root_routeset = req.routeset;
            const auto r = fw::run_frontend(fr);
            if (check.get<bool>("--json")) {
                Object ob{{"ok", r.ok()}, {"diagnostics", fw::daemon::diagnostics_json(r.diags)}};
                if (r.ok())
                    ob.emplace_back("summary", fw::daemon::summary_json(r));
                if (check.get<bool>("--ir"))
                    ob.emplace_back("ir", fw::ir::to_json(r.config));
                o.print_json(std::move(ob));
                return finish(o, r.ok() ? exit_ok : exit_error);
            }
            fw::daemon::print_diagnostics(o, r.diags);
            if (!r.ok())
                return finish(o, exit_error);
            if (check.get<bool>("--ir"))
                o.outln("{}", fw::ir::to_json(r.config).dump(true));
            else
                fw::daemon::print_summary(o, r, fr.file);
            return finish(o, exit_ok);
        }
        if (program.is_subcommand_used(load_cmd)) {
            std::vector<std::string> only_ifaces;
            for (const auto& raw : load_cmd.get<std::vector<std::string>>("--only")) {
                std::size_t pos = 0;
                while (pos <= raw.size()) {
                    const std::size_t comma = raw.find(',', pos);
                    const std::string_view part =
                        comma == std::string::npos ? std::string_view{raw}.substr(pos)
                                                   : std::string_view{raw}.substr(pos, comma - pos);
                    if (part.empty())
                        return finish(o, o.fail("--only : nom d'interface vide"));
                    if (!std::ranges::contains(only_ifaces, part))
                        only_ifaces.emplace_back(part);
                    if (comma == std::string::npos)
                        break;
                    pos = comma + 1;
                }
            }
            return run_remote({.cmd = Cmd::Load, .load = request_from(load_cmd, true),
                               .only_ifaces = std::move(only_ifaces),
                               .dry_run = load_cmd.get<bool>("--dry-run"), .json = load_cmd.get<bool>("--json")});
        }
        if (program.is_subcommand_used(promote_cmd))
            return run_remote({.cmd = Cmd::Promote});
        if (program.is_subcommand_used(abort_cmd))
            return run_remote({.cmd = Cmd::Abort});
        if (program.is_subcommand_used(reload_cmd))
            return run_remote({.cmd = Cmd::Reload});
        if (program.is_subcommand_used(rollback_cmd)) {
            const auto rev = rollback_cmd.present<unsigned>("revision");
            return run_remote({.cmd = Cmd::Rollback, .revision = rev ? std::optional<std::uint32_t>(*rev) : std::nullopt});
        }
        if (program.is_subcommand_used(unload_cmd))
            return run_remote({.cmd = Cmd::Unload, .force = unload_cmd.get<bool>("--force")});
        if (program.is_subcommand_used(status_cmd))
            return run_remote({.cmd = Cmd::Status, .json = status_cmd.get<bool>("--json")});
        for (auto [cmd, kind] : {std::pair{&ruleset_cmd, Cmd::Ruleset}, std::pair{&routeset_cmd, Cmd::Routeset}}) {
            if (!program.is_subcommand_used(*cmd))
                continue;
            // La validation (« nom attendu ») est faite par le démon (dispatch).
            return run_remote({.cmd = kind, .json = cmd->get<bool>("--json"), .action = cmd->get<std::string>("action"),
                               .name = cmd->present<std::string>("name").value_or("")});
        }
        if (program.is_subcommand_used(set_cmd)) {
            const auto action = set_cmd.get<std::string>("action");
            const auto elems = set_cmd.get<std::vector<std::string>>("element");
            std::string elem;
            if (action == "flush") {
                if (!elems.empty())
                    return finish(o, o.fail("set flush : aucun élément attendu"));
            } else if (elems.empty()) {
                return finish(o, o.fail(std::format("set {} : élément attendu", action)));
            } else if (elems.size() == 2) {
                if (elems[0] != "domain")
                    return finish(o, o.fail(std::format("set {} : mot-clé inattendu « {} » (attendu : domain <hôte>)",
                                                        action, elems[0])));
                elem = std::format("domain:{}", elems[1]);
            } else {
                elem = elems[0];
            }
            std::optional<std::chrono::seconds> timeout;
            if (const auto t = set_cmd.present<std::string>("--timeout")) {
                if (action != "add")
                    return finish(o, o.fail("--timeout ne s'applique qu'à 'set add'"));
                timeout = parse_duration(*t);
                if (!timeout)
                    return finish(o, o.fail(std::format("durée invalide : {} (ex. 30s, 5m, 1h)", *t)));
            }
            return run_remote({.cmd = Cmd::Set, .action = action, .name = set_cmd.get<std::string>("name"),
                               .element = elem,
                               .timeout = timeout ? std::optional<std::uint64_t>(timeout->count()) : std::nullopt});
        }
        if (program.is_subcommand_used(monitor_cmd)) {
            // M4.1 : stream d'événements de log depuis le démon (une trame = une ligne JSON).
            Request req;
            req.cmd = Cmd::Monitor;
            req.json = monitor_cmd.get<bool>("--jsonl");
            if (const auto r = monitor_cmd.present<std::string>("--rule"))
                req.filter_rule = *r;
            if (const auto c = monitor_cmd.present<std::string>("--chain"))
                req.filter_chain = *c;
            if (const auto rs = monitor_cmd.present<std::string>("--ruleset"))
                req.filter_ruleset = *rs;
            if (const auto m = monitor_cmd.present<unsigned>("--max"))
                req.max_events = *m;
            if (const auto s = monitor_cmd.present<unsigned>("--idle"))
                req.idle_s = *s;
            const bool jsonl = req.json;
            const auto res = fw::daemon::send_monitor(socket_path(), req, [&](const std::string& line) {
                if (jsonl) {
                    std::println("{}", line);
                    return true;
                }
                // Rendu texte compact : epoch rule chain hook verdict src:sport -> dst:dport
                if (const auto v = fw::json::parse(line)) {
                    const auto& o = *v;
                    const auto get = [&](const char* k) -> std::string {
                        const auto* x = o.find(k);
                        return x && !x->is_null() ? x->as_string() : std::string();
                    };
                    const auto num = [&](const char* k) -> std::int64_t {
                        const auto* x = o.find(k);
                        return x && x->is_int() ? x->as_int() : 0;
                    };
                    std::println("{} epoch={} {} « {} » {} {} {}:{} -> {}:{} len={}", num("ts_ns"), num("epoch"),
                                 get("chain"), get("rule"), get("hook"), get("verdict"), get("src"), num("sport"),
                                 get("dst"), num("dport"), num("len"));
                } else {
                    std::println("{}", line);
                }
                std::fflush(stdout);
                return true;
            });
            if (!res) {
                std::print(stderr, "lfwall : {}\n", res.error());
                return exit_error;
            }
            if (!res->err.empty())
                std::print(stderr, "{}", res->err);
            return res->exit;
        }
        if (program.is_subcommand_used(stats_cmd)) {
            const bool json = stats_cmd.get<bool>("--json");
            const bool prom = stats_cmd.get<bool>("--prom");
            if (json && prom) {
                std::println(stderr, "lfwall : --json et --prom sont mutuellement exclusifs");
                return exit_usage;
            }
            return run_remote({.cmd = Cmd::Stats, .json = json, .prom = prom});
        }
        if (program.is_subcommand_used(flows_cmd))
            return run_remote({.cmd = Cmd::Flows,
                               .json = flows_cmd.get<bool>("--json"),
                               .nat_only = flows_cmd.get<bool>("--nat"),
                               .filter_proto = flows_cmd.present<std::string>("--proto").value_or("")});
        if (program.is_subcommand_used(version_cmd)) {
            // Révision active demandée au démon ; injoignable → « inconnue » (jamais d'échec).
            std::optional<std::int64_t> rev;
            if (const auto res = fw::daemon::send_command(socket_path(), {.cmd = Cmd::Status, .json = true});
                res && res->exit == 0)
                if (const auto v = fw::json::parse(res->out); v && v->find("revision") && v->find("revision")->is_int())
                    rev = v->find("revision")->as_int();
            if (version_cmd.get<bool>("--json")) {
                o.print_json(Object{{"lfwall", LFWALL_VERSION}, {"dsl", fw::parser::max_dsl_version},
                                    {"revision", rev ? fw::json::Value(*rev) : fw::json::Value(nullptr)}});
                return finish(o, exit_ok);
            }
            o.outln("lfwall {} · DSL v{} · révision déployée : {}", LFWALL_VERSION, fw::parser::max_dsl_version,
                    !rev ? "inconnue" : *rev ? std::to_string(*rev) : "aucune");
            return finish(o, exit_ok);
        }
    } catch (const std::exception& e) {
        return finish(o, o.fail(e.what()));
    }

    std::println(stderr, "{}", program.help().str());
    return exit_usage;
}
