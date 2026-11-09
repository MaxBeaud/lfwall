// Réduction des privilèges de lfwalld (spec 8.1, D20 3c-2a).
#pragma once

#include <expected>
#include <span>
#include <string>

namespace fw::daemon {

// Réduit les capacités du processus à CAP_BPF + CAP_NET_ADMIN + CAP_PERFMON.
// Sûr sans privilèges (processus non-root ou déjà durci : ne retire que ce qui
// est détenu). Échec fermé si le support capacités manque à la compilation. À appeler AVANT de créer le moindre thread
// (les capacités sont par thread).
[[nodiscard]] std::expected<void, std::string> drop_caps();

// Réduit les capacités (permitted/effective/bornage) à `keep` ∩ détenues ; inheritable et
// ambiant vidés. Sûr sans privilèges : sans CAP_SETPCAP le bornage n'est pas touché, et un
// processus non-root n'a rien à perdre. `lockdown` ajoute SECBIT_NOROOT(+LOCKED) (si
// CAP_SETPCAP) et PR_SET_NO_NEW_PRIVS — voulu pour lfwalld, PAS pour le spawner qui doit
// pouvoir setuid ses fils. Valeurs = constantes CAP_* (int).
[[nodiscard]] std::expected<void, std::string> reduce_caps(std::span<const int> keep, bool lockdown);

// Vrai si le support capacités (libcap) a été compilé.
[[nodiscard]] bool caps_supported() noexcept;

} // namespace fw::daemon
