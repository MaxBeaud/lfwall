// Réduction des privilèges de lfwalld (spec 8.1, D20 3c-2a).
#pragma once

#include <expected>
#include <string>

namespace fw::daemon {

// Réduit les capacités du processus à CAP_BPF + CAP_NET_ADMIN + CAP_PERFMON.
// Sûr sans privilèges (processus non-root ou déjà durci : ne retire que ce qui
// est détenu). Échec fermé si le support capacités manque à la compilation. À appeler AVANT de créer le moindre thread
// (les capacités sont par thread).
[[nodiscard]] std::expected<void, std::string> drop_caps();

// Vrai si le support capacités (libcap) a été compilé.
[[nodiscard]] bool caps_supported() noexcept;

} // namespace fw::daemon
