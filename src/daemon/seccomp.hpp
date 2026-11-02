// Verrouillage seccomp du worker d'inspection (spec 8.1, D20 3b).
#pragma once

#include <expected>
#include <string>

namespace fw::daemon {

// no_new_privs + filtre seccomp (denylist : les syscalls dangereux tuent le processus).
// Échec = fail-closed : l'appelant (le worker) doit sortir.
[[nodiscard]] std::expected<void, std::string> lock_down();

} // namespace fw::daemon
