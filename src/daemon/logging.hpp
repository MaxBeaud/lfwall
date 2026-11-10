#pragma once

// Pompe à événements de log du démon (M4.2/M4.3, SPEC 10.6).
//
// Le cœur (lfwall_core) ne dépend JAMAIS de spdlog : seul lfwalld branche un
// sink spdlog via set_log_sink() (logging_spdlog.cpp, compilé dans lfwalld
// uniquement — le worker seccomp'd ne doit pas embarquer de lib de logging).
// Sans sink installé, log_event() est un no-op (le worker, le CLI `check`).

#include <cstdint>
#include <expected>
#include <functional>
#include <string>

namespace fw::daemon {

// Niveaux mappés sur les sévérités RFC 5424 (debug=7 … error=3).
enum class LogLevel : std::uint8_t { Debug = 0, Info = 1, Warn = 2, Error = 3 };

// `json_line` : l'événement déjà sérialisé en une ligne JSON (champs
// structurés inclus) — le sink spdlog n'a qu'à l'envoyer tel quel.
using LogSink = std::function<void(LogLevel, const std::string& json_line)>;

// Installe le sink (une fois, au démarrage de lfwalld). Non thread-safe :
// à appeler avant les threads.
void set_log_sink(LogSink sink);

// Émet un événement de log. No-op si aucun sink n'est branché.
void log_event(LogLevel level, const std::string& json_line);

// Options des exporteurs de lfwalld (M4.3). Implémentation spdlog dans
// logging_spdlog.cpp, compilé UNIQUEMENT dans lfwalld.
struct SpdlogOptions {
    bool stderr_sink = true;
    std::string syslog_target; // "udp:host:port" ou "unix:/dev/log" ; vide = off
    std::string jsonl_path;    // vide = off
};

// Crée le logger « lfwalld » (sinks stderr/syslog RFC 5424/fichier JSONL) et
// branche le sink cœur. Sans spdlog à la compilation : erreur explicite.
[[nodiscard]] std::expected<void, std::string> init_spdlog_logging(const SpdlogOptions& opts);

} // namespace fw::daemon
