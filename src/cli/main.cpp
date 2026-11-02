// lfwall — CLI (section 7).
//
// Codes de sortie : 0 succès ; 1 erreur (diagnostics sur stderr au format
// `fichier:ligne:col — code — message`) ; 2 usage ; 3 non implémenté.
//
// Pilote mince : la logique privilégiée vit dans `fw::daemon::Service`, qui
// écrit dans un `Output` ; ce fichier ne fait que vider ce puits.

#include "common/parse.hpp"
#include "compiler/maps.hpp"
#include "daemon/loader.hpp"
#include "daemon/service.hpp"
#include "daemon/state.hpp"
#include "frontend.hpp"
#include "parser/parser.hpp"

#include <argparse/argparse.hpp>

#include <charconv>
#include <cstdio>
#include <filesystem>
#include <print>
#include <ranges>

namespace {

namespace fs = std::filesystem;
using fw::daemon::Output;
using fw::json::Object;

constexpr int exit_ok = 0, exit_error = 1, exit_usage = 2, exit_unimplemented = 3;

// Vide le puits sur stdout/stderr (les chaînes contiennent déjà leurs sauts de
// ligne : aucun ajout) et renvoie le code de sortie.
int finish(const Output& o, int code) {
    std::fwrite(o.out.data(), 1, o.out.size(), stdout);
    std::fflush(stdout);
    std::fwrite(o.err.data(), 1, o.err.size(), stderr);
    std::fflush(stderr);
    return code;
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
            fw::daemon::Service svc;
            const int rc = svc.load(request_from(load_cmd, true), load_cmd.get<bool>("--dry-run"),
                                    load_cmd.get<bool>("--json"), o);
            return finish(o, rc);
        }
        if (program.is_subcommand_used(reload_cmd)) {
            fw::daemon::Service svc;
            const int rc = svc.reload(o);
            return finish(o, rc);
        }
        if (program.is_subcommand_used(rollback_cmd)) {
            const auto rev = rollback_cmd.present<unsigned>("revision");
            fw::daemon::Service svc;
            const int rc = svc.rollback(rev ? std::optional<std::uint32_t>(*rev) : std::nullopt, o);
            return finish(o, rc);
        }
        if (program.is_subcommand_used(unload_cmd)) {
            fw::daemon::Service svc;
            const int rc = svc.unload(unload_cmd.get<bool>("--force"), o);
            return finish(o, rc);
        }
        if (program.is_subcommand_used(status_cmd)) {
            fw::daemon::Service svc;
            const int rc = svc.status(status_cmd.get<bool>("--json"), o);
            return finish(o, rc);
        }
        for (auto [cmd, is_routeset] : {std::pair{&ruleset_cmd, false}, std::pair{&routeset_cmd, true}}) {
            if (!program.is_subcommand_used(*cmd))
                continue;
            const auto action = cmd->get<std::string>("action");
            fw::daemon::Service svc;
            if (action == "list")
                return finish(o, svc.list_modules(is_routeset, cmd->get<bool>("--json"), o));
            const auto name = cmd->present<std::string>("name");
            if (!name)
                return finish(o, o.fail(std::format("{} {} : nom attendu", is_routeset ? "routeset" : "ruleset", action)));
            return finish(o, svc.toggle_module(is_routeset, *name, action == "enable", o));
        }
        if (program.is_subcommand_used(set_cmd)) {
            const auto action = set_cmd.get<std::string>("action");
            const auto elem = set_cmd.present<std::string>("element");
            if (action != "flush" && !elem)
                return finish(o, o.fail(std::format("set {} : élément attendu", action)));
            std::optional<std::chrono::seconds> timeout;
            if (const auto t = set_cmd.present<std::string>("--timeout")) {
                if (action != "add")
                    return finish(o, o.fail("--timeout ne s'applique qu'à 'set add'"));
                timeout = parse_duration(*t);
                if (!timeout)
                    return finish(o, o.fail(std::format("durée invalide : {} (ex. 30s, 5m, 1h)", *t)));
            }
            fw::daemon::Service svc;
            const int rc = svc.set_command(action, set_cmd.get<std::string>("name"), elem.value_or(""), timeout, o);
            return finish(o, rc);
        }
        if (program.is_subcommand_used(monitor_cmd) || program.is_subcommand_used(stats_cmd)) {
            std::println(stderr, "lfwall : non implémenté — nécessite le démon slow-path (sections 5/6 de la spec à rédiger)");
            return exit_unimplemented;
        }
        if (program.is_subcommand_used(version_cmd)) {
            const fw::daemon::Store store{fw::daemon::default_state_dir()};
            const auto st = store.state();
            const auto rev = st ? st->active : 0;
            if (version_cmd.get<bool>("--json")) {
                o.print_json(Object{{"lfwall", LFWALL_VERSION}, {"dsl", fw::parser::max_dsl_version}, {"revision", rev}});
                return finish(o, exit_ok);
            }
            o.outln("lfwall {} · DSL v{} · révision déployée : {}", LFWALL_VERSION, fw::parser::max_dsl_version,
                    rev ? std::to_string(rev) : "aucune");
            return finish(o, exit_ok);
        }
    } catch (const std::exception& e) {
        return finish(o, o.fail(e.what()));
    }

    std::println(stderr, "{}", program.help().str());
    return exit_usage;
}
