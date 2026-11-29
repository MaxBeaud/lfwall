// lfwall — protocole de contrôle du démon (socket Unix, SOCK_STREAM).
//
// Trame = u32 longueur (octets de charge, little-endian) + charge. La requête
// est un objet JSON ; la réponse est binaire (code de sortie + stdout + stderr
// bruts, sans échappement).

#pragma once

#include "daemon/service.hpp"

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace fw::daemon {

inline constexpr std::size_t max_control_frame = 4u << 20; // 4 MiB

enum class Cmd { Load, Reload, Rollback, Unload, Status, Set, Ruleset, Routeset, Stats, Monitor, Flows, Promote, Abort };

struct Request {
    Cmd cmd = Cmd::Status;
    LoadRequest load;                          // load
    std::vector<std::string> only_ifaces;      // load : --only (M7.5 canary)
    bool dry_run = false;                      // load
    bool json = false;                         // load, status, ruleset/routeset list, stats, flows
    bool prom = false;                         // stats : --prom (SPEC 10.6)
    bool nat_only = false;                     // flows : --nat
    std::optional<std::uint32_t> revision;     // rollback
    bool force = false;                        // unload
    std::string action;                        // set : add|remove|flush ; ruleset/routeset : list|enable|disable
    std::string name;                          // set, ruleset/routeset
    std::string element;                       // set
    std::optional<std::uint64_t> timeout;      // set add (secondes)
    // monitor (M4.1) : stream d'événements de log ; filtres et bornes optionnels.
    std::optional<std::uint64_t> max_events;   // monitor : arrêt après N événements
    std::optional<std::uint64_t> idle_s;       // monitor : arrêt après S s sans événement
    std::string filter_rule;                   // monitor : --rule
    std::string filter_chain;                  // monitor : --chain
    std::string filter_ruleset;                // monitor : --ruleset (event ruleset name)
    std::string filter_proto;                  // flows : --proto
};

[[nodiscard]] std::vector<std::uint8_t> encode_request(const Request&);
[[nodiscard]] std::expected<Request, std::string> decode_request(std::span<const std::uint8_t>);

struct Response {
    int exit = 0;
    std::string out, err;
};
struct ClientResult {
    int exit = 0;
    std::string out, err;
};

// Réponse : i32 code (LE) + u32 n + n octets stdout + u32 m + m octets stderr.
[[nodiscard]] std::vector<std::uint8_t> encode_response(int exit, const std::string& out, const std::string& err);
[[nodiscard]] std::expected<Response, std::string> decode_response(std::span<const std::uint8_t>);

// Trames (boucles sur lectures/écritures partielles ; longueur bornée avant allocation).
[[nodiscard]] std::expected<void, std::string> send_frame(int fd, std::span<const std::uint8_t> payload);
[[nodiscard]] std::expected<std::vector<std::uint8_t>, std::string> recv_frame(int fd);

// Se connecte au socket, envoie la requête, lit la réponse.
[[nodiscard]] std::expected<ClientResult, std::string> send_command(const std::filesystem::path& socket,
                                                                    const Request& req);

// M4.1 `monitor` : envoie la requête puis stream les événements (une trame
// = une ligne JSON) jusqu'à fermeture par le démon (max_events atteint ou
// arrêt). `on_event` renvoie false pour demander l'arrêt. Le résultat
// rapporté est l'en-tête de réponse (exit/out/err) ; la fin de stream
// « connexion fermée » est normale et non une erreur.
[[nodiscard]] std::expected<ClientResult, std::string>
send_monitor(const std::filesystem::path& socket, const Request& req,
             const std::function<bool(const std::string& line)>& on_event);

// Exécute la requête sur le service ; renvoie le code de sortie.
int dispatch(const Request&, Service&, Output&);

} // namespace fw::daemon
