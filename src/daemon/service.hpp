// lfwall — service privilégié (logique des commandes load/reload/rollback/…).
//
// Extrait du CLI pour pouvoir être piloté par un démon : toute la sortie passe
// par un `Output` injecté (jamais directement stdout/stderr).

#pragma once

#include "common/json.hpp"
#include "daemon/loader.hpp"
#include "daemon/state.hpp"
#include "frontend.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <format>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fw::daemon {

// Puits de sortie : remplace `std::println` / `std::println(stderr, …)`.
struct Output {
    std::string out; // destiné à stdout
    std::string err; // destiné à stderr

    // Écrit « <formaté>\n » ; sémantique identique à std::println.
    template <class... A>
    void outln(std::format_string<A...> f, A&&... a) {
        out += std::format(f, std::forward<A>(a)...);
        out += '\n';
    }
    template <class... A>
    void errln(std::format_string<A...> f, A&&... a) {
        err += std::format(f, std::forward<A>(a)...);
        err += '\n';
    }

    int fail(std::string_view msg); // err += "lfwall : {msg}\n" ; renvoie 1
    void print_json(fw::json::Value v); // insère {"schema",1} en tête puis dump
};

// Partagés entre `check` (local) et `Service::load`.
void print_diagnostics(Output& o, const fw::Diagnostics& d);
[[nodiscard]] fw::json::Value diagnostics_json(const fw::Diagnostics& d);
[[nodiscard]] fw::json::Value summary_json(const fw::FrontendResult& r);
void print_summary(Output& o, const fw::FrontendResult& r, const std::filesystem::path& file);

struct ServicePaths {
    std::filesystem::path state_dir = default_state_dir();
    std::filesystem::path pin_dir = default_pin_dir();
    std::filesystem::path bpf_object = default_bpf_object();
    // Contenu de `bpf_object`, lu une fois au démarrage de lfwalld AVANT
    // l'abandon des capacités ; chaque Service ouvre le BPF depuis ces octets.
    // Vide : le Loader échouera à l'ouverture (rien n'est relu sur disque).
    std::string bpf_object_elf;
};

class Service {
public:
    explicit Service(ServicePaths paths = {});

    int load(const LoadRequest&, bool dry_run, bool json, Output&,
             const std::vector<std::string>& only_ifaces = {});
    int reload(Output&);
    int rollback(std::optional<std::uint32_t> target, Output&);
    int promote(Output&);
    int abort_canary(Output&);
    int unload(bool force, Output&);
    int status(bool json, Output&);
    int stats(bool json, Output&, bool prom = false); // M4.1 / 10.6 : compteurs lfw_stats + lfw_ring_drops, noms via l'IR active
    int flows(bool json, bool nat_only, const std::string& filter_proto, Output&); // M7.1 : conntrack dump
    int set_command(const std::string& sub, const std::string& name, const std::string& elem,
                    std::optional<std::chrono::seconds> timeout, Output&);
    int toggle_module(bool routeset, const std::string& name, bool enable, Output&);
    int list_modules(bool routeset, bool json, Output&);

    // M7.3 (SPEC 10.3): best-effort replay of persisted dynamic set entries
    // into pinned BPF maps on daemon restart when an active revision exists.
    void restore_dyn_sets_on_boot();

private:
    struct Session; // défini dans service.cpp

    ServicePaths paths_;

    [[nodiscard]] std::unique_ptr<Loader> loader() const;
    int deploy(Session& s, const fw::ir::Config& cfg, const LoadRequest& req, bool record, Output& o,
               std::uint32_t rollback_to = 0);
    int deploy_canary(Session& s, const fw::ir::Config& cfg, const LoadRequest& req,
                      const std::vector<std::string>& only_ifaces, Output& o);
    static std::vector<std::string> compiled_modules(const Session& s, bool routeset);
};

} // namespace fw::daemon
