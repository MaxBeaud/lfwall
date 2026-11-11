#pragma once

// Section 4 : fonctions d'inspection Luau.
//
// Chargement : `--!strict` exigé, compilation `optimizationLevel 2`, puis code
// natif (CodeGen) — jamais d'exécution interprétée. Liaison statique : une
// fonction globale par règle inspect (et par policy inspect), et rien d'autre.

#include "common/diagnostic.hpp"
#include "ir/ir.hpp"

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace fw::luau {

struct EntryPoint {
    std::string name;
    std::size_t params = 0;
    SourceLoc loc;
};

struct Script {
    std::string path;
    std::string bytecode;               // optimizationLevel 2
    std::vector<EntryPoint> functions;  // fonctions globales de premier niveau
};

[[nodiscard]] bool codegen_supported() noexcept;

// Identifiant Luau valide (hors mots-clés) : condition pour nommer une règle inspect.
[[nodiscard]] bool is_valid_identifier(std::string_view name) noexcept;

// Parse, vérifie `--!strict` et compile. nullopt si erreur (diagnostics émis).
// `confiance` (S6) : le script est contrôlé puis lu depuis le MÊME descripteur
// (openat2 RESOLVE_BENEATH + fstat) — un défaut fait échouer le chargement.
// Slow path : toujours true (re-vérif à chaque rafraîchissement d'époque).
[[nodiscard]] std::optional<Script> load_script(const std::filesystem::path& path, Diagnostics& d,
                                                bool confiance = true);
[[nodiscard]] std::optional<Script> load_source(std::string_view source, const std::string& name, Diagnostics& d);

// Liaison statique règles ↔ fonctions (4.1, 3.8). Sans script, toute règle
// inspect est une erreur.
void bind(const ir::Config& cfg, const Script* script, Diagnostics& d);

// --- Exécution (slow-path) ---------------------------------------------------------

// Événement remonté par le noyau (3.6 étape 2).
struct InspectEvent {
    ir::Hook hook = ir::Hook::Ingress;
    std::string iface;
    std::string rule;                    // nom de la règle (ou policy_<chaîne>)
    std::span<const std::uint8_t> frame; // slice ≤ 256 o à partir de L2
    std::uint32_t ip_len = 0;            // taille IP totale (le slice peut être tronqué)
};

// Avis de la fonction : true = drop, false = allow, "reject" = reject (10.1),
// nullopt = pas d'avis (exception, timeout, retour non booléen) → policy + alerte.
struct Verdict {
    std::optional<bool> drop;
    bool reject = false; // retour « "reject" » → verdict reject
    std::string error; // non vide si pas d'avis
};

// Une VM par worker ; bytecode partagé en lecture seule (3.6).
class Inspector {
public:
    static constexpr std::size_t default_memory_limit = 32u << 20; // 32 MiB par VM

    // M4.2 : `fw.log(level, msg, fields)` dans le script → rappelé ici (le
    // worker l'envoie au démon sur son canal existant ; `fields` = JSON).
    using LogHandler = std::function<void(std::uint8_t level, const std::string& msg, const std::string& fields_json)>;
    LogHandler on_log;

    // D6 : `fw.set(name):add/remove/contains` → appel synchrone au démon.
    // action : 1=add 2=remove 3=contains ; retourne ok (contains : présent).
    using SetOpHandler = std::function<std::expected<bool, std::string>(const std::string& set, std::uint8_t action,
                                                                        const std::string& elem, std::uint64_t ttl_s)>;
    SetOpHandler on_set_op;

    explicit Inspector(const Script& script, std::chrono::milliseconds budget = std::chrono::milliseconds(50),
                       std::size_t memory_limit = default_memory_limit);
    ~Inspector();
    Inspector(const Inspector&) = delete("une VM Luau n'est pas copiable");
    Inspector& operator=(const Inspector&) = delete("une VM Luau n'est pas copiable");

    [[nodiscard]] Verdict call(const InspectEvent& ev);
    // Interrompt l'appel en cours (hot-reload, 3.6) ; sûr depuis un autre thread.
    void cancel() noexcept;
    [[nodiscard]] std::size_t memory_used() const noexcept;

    struct State;

private:
    static void* allocate(void* ud, void* ptr, std::size_t osize, std::size_t nsize) noexcept;
    std::unique_ptr<State> s_;
};

} // namespace fw::luau
