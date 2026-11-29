#pragma once

// État persistant du démon (section 7) : révisions déployées (IR stocké,
// 3.4 — le rollback ne relit jamais les `.fw`), dernier fichier chargé,
// racines additionnelles activées (D18).

#include "common/fd.hpp"
#include "common/json.hpp"
#include "ir/ir.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace fw::daemon {

// Répertoire d'état : $LFWALL_STATE_DIR, sinon /var/lib/lfwall.
[[nodiscard]] std::filesystem::path default_state_dir();

// Révisions conservées (le stockage des IR ne croît pas sans fin).
inline constexpr std::size_t max_revisions = 50;

struct LoadRequest {
    std::string file;      // chemin absolu du fichier d'entrée
    std::string root;      // --root
    std::string routeset;  // --routeset
    std::string script;    // --script (Luau)
    bool offload = true;   // --offload=auto|off
};

// Codec JSON d'une requête de chargement (état, révisions, protocole de contrôle).
[[nodiscard]] json::Value request_json(const LoadRequest& r);
[[nodiscard]] LoadRequest request_from(const json::Value& v);

// État d'un déploiement canary en cours (M7.5, SPEC 10.5).
struct CanaryState {
    std::uint32_t revision = 0;
    std::uint32_t generation = 0;
    std::vector<std::string> ifaces;
    LoadRequest request;
};

struct State {
    std::uint32_t active = 0;             // révision active (0 = aucune)
    std::uint32_t generation = 0;         // génération de maps active (0/1)
    // Révision présente dans chaque slot de génération (0 = vide) : un
    // rollback vers l'autre slot est une simple bascule (5.1).
    std::array<std::uint32_t, 2> slots{};
    std::optional<LoadRequest> last;      // pour `reload`
    // Racines additionnelles (D18), dans l'ordre d'activation (= ordre de fusion).
    std::vector<std::string> extra_rulesets;
    std::vector<std::string> extra_routesets;
    std::optional<CanaryState> canary;    // canary actif (10.5), absent sinon
};

struct Revision {
    std::uint32_t number = 0;
    std::string created;                  // ISO 8601 UTC
    LoadRequest request;
    ir::Config config;
};

// Persisted dynamic set entry (M7.3, SPEC 10.3).
// `expires_at` is wall-clock Unix epoch seconds (0 = permanent).
struct DynSetEntry {
    std::string elem;
    std::uint64_t expires_at = 0;
};

using DynSetMap = std::map<std::string, std::vector<DynSetEntry>>;

// Canonicalize a dynamic set element string (CIDR or port) so add/remove match
// consistently (e.g. "10.0.0.5" <-> "10.0.0.5/32").
[[nodiscard]] std::string canonicalize_dyn_elem(ir::SetKind kind, std::string_view elem);

class Store {
public:
    explicit Store(std::filesystem::path dir) : dir_(std::move(dir)) {}

    [[nodiscard]] std::expected<State, std::string> state() const;
    [[nodiscard]] std::expected<void, std::string> save(const State& s) const;

    // Persisted dynamic sets (`dyn_sets.json`, M7.3).
    [[nodiscard]] std::expected<DynSetMap, std::string> dyn_sets() const;
    [[nodiscard]] std::expected<void, std::string> save_dyn_sets(const DynSetMap& m) const;
    [[nodiscard]] std::expected<void, std::string> dyn_set_add(const std::string& set, ir::SetKind kind,
                                                               std::string_view elem,
                                                               std::optional<std::chrono::seconds> timeout) const;
    [[nodiscard]] std::expected<void, std::string> dyn_set_remove(const std::string& set, ir::SetKind kind,
                                                                  std::string_view elem) const;
    [[nodiscard]] std::expected<void, std::string> dyn_set_flush(const std::string& set) const;

    // Enregistre une nouvelle révision (numéro auto-incrémenté).
    [[nodiscard]] std::expected<Revision, std::string> add(const LoadRequest& req, const ir::Config& cfg) const;
    [[nodiscard]] std::expected<Revision, std::string> revision(std::uint32_t n) const;
    [[nodiscard]] std::vector<std::uint32_t> revisions() const;

    [[nodiscard]] const std::filesystem::path& dir() const noexcept { return dir_; }

    // Verrou exclusif (flock) sur le répertoire d'état : sérialise les
    // commandes mutantes ; libéré à la destruction du descripteur.
    [[nodiscard]] std::expected<Fd, std::string> lock() const;

    // Supprime les révisions au-delà des `keep` plus récentes, sauf `protect`
    // (révision active, révisions encore présentes dans un slot).
    void prune(std::size_t keep, std::span<const std::uint32_t> protect) const;

private:
    std::filesystem::path dir_;
};

// Différences de règles/routes entre deux IR (`load --dry-run`).
struct Diff {
    std::vector<std::string> added;
    std::vector<std::string> removed;
    std::vector<std::string> changed;
    [[nodiscard]] bool empty() const noexcept { return added.empty() && removed.empty() && changed.empty(); }
};

[[nodiscard]] Diff diff(const ir::Config& before, const ir::Config& after);

} // namespace fw::daemon
