#pragma once

// S10 (audit, CWE-1188) — auto-audit mémoire noyau au démarrage du démon.
//
// Rien ne vérifiait l'état de durcissement du noyau vis-à-vis de BPF (les
// sysctls figurent parmi les hypothèses de sécurité de PART 2 de l'audit) et
// rien ne signalait le coût de RLIMIT_MEMLOCK = ∞ (les cartes lfw_flows /
// lfw_conns, ~35 Mo, deviennent remplissables par le trafic — audit PART 3).
//
// Comportement (mandat S10) : AVERTISSEMENT, jamais de refus — les opérateurs
// qui font tourner le démon dans un noyau confiné (conteneur, bac à sable)
// doivent conserver un service fonctionnel. Une ligne résumée machine-lisible
// (champs `clé=valeur ;` stables) récapitule les écarts.

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fw::daemon {

// Valeurs de sysctls lues (avec chemins injectables pour les tests) ; un
// std::optional vide = sysctl absent ou illisible (noyau simplifié).
struct SysctlStates {
    std::optional<long> unprivileged_bpf_disabled; // attendu 2 (CAP_BPF requis pour bpf())
    std::optional<long> bpf_jit_harden;            // attendu >= 1 (durcissement du JIT)
};

// Lit les deux sysctls. Chemins par défaut : /proc/sys/kernel/
// unprivileged_bpf_disabled et /proc/sys/net/core/bpf_jit_harden.
[[nodiscard]] SysctlStates read_sysctls(std::string_view unpriv_path = "/proc/sys/kernel/unprivileged_bpf_disabled",
                                        std::string_view jit_path = "/proc/sys/net/core/bpf_jit_harden");

// Écarts de durcissement (français, une entrée par écart) — testé avec des
// valeurs injectées ; vide quand tout est conforme.
[[nodiscard]] std::vector<std::string> sysctl_audit_warnings(const SysctlStates& s);

// Ligne résumée machine-lisible (une seule, mandate S10) : préfixe stable
// « audit noyau » + champs clé=valeur + écarts.
[[nodiscard]] std::string sysctl_audit_line(const SysctlStates& s);

} // namespace fw::daemon
