// Verrouillage seccomp du worker d'inspection (spec 8.1, S9 : deux niveaux).
//
//  1. lock_down() — denylist KILL_PROCESS : open*/openat*/socket*, exec*,
//     fork/vfork, ptrace, pidfd*, bpf(), process_vm_*, userfaultfd,
//     mmap/mprotect PROT_EXEC (un KILL l'emporte toujours sur un ALLOW d'un
//     filtre plus récent) ;
//  2. apply_worker_allowlist() — défaut EPERM hors du profil exact de la
//     boucle d'événements (E/S socketpair, horloges, allocateur), fermant
//     tout « futur syscall » imprévu.
//
// Les listes par noms sont exposées pour les tests de mapping (tests/main.cpp).
#pragma once

#include <expected>
#include <string>
#include <vector>

namespace fw::daemon {

// no_new_privs + denylist KILL_PROCESS (passe 1). Échec = fail-closed :
// l'appelant (le worker) doit sortir.
[[nodiscard]] std::expected<void, std::string> lock_down();

// Passe 2 (two-tier, S9) : défaut EPERM hors de l'allowlist de la boucle
// d'événements du worker. À installer APRÈS lock_down().
[[nodiscard]] std::expected<void, std::string> apply_worker_allowlist();

// Denylist de la passe 1 — noms libseccomp (tests de mapping).
[[nodiscard]] std::vector<const char*> denylist_syscalls();

// Allowlist de la passe 2 — noms libseccomp (tests de mapping).
[[nodiscard]] std::vector<const char*> worker_allowlist_syscalls();

} // namespace fw::daemon
