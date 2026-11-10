#include "daemon/logging.hpp"

#include <utility>

namespace fw::daemon {

namespace {
// Installé une fois par set_log_sink() AVANT le démarrage des threads ;
// ensuite lu sans verrou (happens-before garanti par le lancement des threads).
LogSink g_sink;
} // namespace

void set_log_sink(LogSink sink) {
    g_sink = std::move(sink);
}

void log_event(LogLevel level, const std::string& json_line) {
    if (g_sink)
        g_sink(level, json_line);
}

} // namespace fw::daemon
