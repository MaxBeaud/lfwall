// S10 (CWE-1188) — durcissement noyau : lecture des sysctls BPF et compte
// rendu machine-lisible. Voir sysctl_audit.hpp pour le contrat.

#include "daemon/sysctl_audit.hpp"

#include <fstream>
#include <format>

namespace fw::daemon {

namespace {

std::optional<long> read_long_sysctl(const std::string& path) {
    std::ifstream in(path);
    long v = 0;
    if (!(in >> v))
        return std::nullopt;
    return v;
}

} // namespace

SysctlStates read_sysctls(std::string_view unpriv_path, std::string_view jit_path) {
    return {.unprivileged_bpf_disabled = read_long_sysctl(std::string(unpriv_path)),
            .bpf_jit_harden = read_long_sysctl(std::string(jit_path))};
}

std::vector<std::string> sysctl_audit_warnings(const SysctlStates& s) {
    std::vector<std::string> out;
    if (!s.unprivileged_bpf_disabled)
        out.push_back("kernel.unprivileged_bpf_disabled : valeur illisible (noyau simplifié ?)");
    else if (*s.unprivileged_bpf_disabled != 2)
        out.push_back(std::format(
            "kernel.unprivileged_bpf_disabled={} (attendu 2) : un utilisateur non privilégié peut "
            "charger des programmes eBPF et sonder les cartes du pare-feu (audit PART 3)",
            *s.unprivileged_bpf_disabled));
    if (!s.bpf_jit_harden)
        out.push_back("net.core.bpf_jit_harden : valeur illisible (noyau simplifié ?)");
    else if (*s.bpf_jit_harden < 1)
        out.push_back(std::format(
            "net.core.bpf_jit_harden={} (attendu ≥ 1) : le JIT eBPF n'est pas durci "
            "(constantes du programme en mémoire divulguées)",
            *s.bpf_jit_harden));
    return out;
}

std::string sysctl_audit_line(const SysctlStates& s) {
    const auto val = [](const std::optional<long>& v) { return v ? std::to_string(*v) : std::string("?"); };
    std::string line = std::format("audit noyau : kernel.unprivileged_bpf_disabled={} ; net.core.bpf_jit_harden={}",
                                   val(s.unprivileged_bpf_disabled), val(s.bpf_jit_harden));
    const auto warnings = sysctl_audit_warnings(s);
    if (warnings.empty())
        return line;
    line += " — écarts : " + warnings.front();
    for (std::size_t i = 1; i < warnings.size(); ++i)
        line += " ; " + warnings[i];
    return line;
}

} // namespace fw::daemon
