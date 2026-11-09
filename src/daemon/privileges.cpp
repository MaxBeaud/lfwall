#include "daemon/privileges.hpp"

#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <iterator>
#include <vector>
#include <format>

#ifdef LFWALL_HAVE_CAP
#include <linux/capability.h>
#include <linux/securebits.h>
#include <sys/capability.h>
#include <sys/prctl.h>
#endif

namespace fw::daemon {

#ifdef LFWALL_HAVE_CAP

namespace {

std::unexpected<std::string> fail(const char* what) {
    return std::unexpected(std::format("{} : {}", what, std::strerror(errno)));
}

constexpr int kept[] = {CAP_BPF, CAP_NET_ADMIN, CAP_PERFMON};

} // namespace

std::expected<void, std::string> drop_caps() { return reduce_caps(kept, true); }

std::expected<void, std::string> reduce_caps(std::span<const int> keep, bool lockdown) {
    const auto is_kept = [&](int c) {
        for (const int k : keep)
            if (k == c) return true;
        return false;
    };
    // Capacités réellement détenues : on ne présume ni root, ni CAP_SETPCAP
    // (un démon durci par systemd, CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN
    // CAP_PERFMON, n'a pas CAP_SETPCAP ; un processus de test non-root n'a rien).
    cap_t cur = ::cap_get_proc();
    if (!cur) return fail("cap_get_proc");
    std::vector<cap_value_t> target;
    target.reserve(keep.size());
    for (const int k : keep) {
        const cap_value_t c = k;
        cap_flag_value_t v = CAP_CLEAR;
        if (::cap_get_flag(cur, c, CAP_PERMITTED, &v) == 0 && v == CAP_SET) target.push_back(c);
    }
    cap_flag_value_t sp = CAP_CLEAR;
    const bool has_setpcap = ::cap_get_flag(cur, CAP_SETPCAP, CAP_EFFECTIVE, &sp) == 0 && sp == CAP_SET;
    ::cap_free(cur);

    // PR_SET_SECUREBITS et PR_CAPBSET_DROP exigent CAP_SETPCAP : sans lui on
    // ne peut qu'espérer que l'environnement (systemd) a déjà durci cela.
    // (Abandonner ses propres capacités via cap_set_proc n'en a jamais besoin.)
    if (has_setpcap) {
        // 1. uid 0 ne doit plus pouvoir regagner de capacités (execve, setuid).
        //    Lecture-modification-écriture : on ne perd pas les bits déjà posés.
        const int bits = ::prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
        if (bits < 0) return fail("prctl(PR_GET_SECUREBITS)");
        constexpr int want = SECBIT_NOROOT | SECBIT_NOROOT_LOCKED;
        if (lockdown && (bits & want) != want && ::prctl(PR_SET_SECUREBITS, bits | want, 0, 0, 0) != 0) {
            // Un bit verrouillé au préalable peut refuser l'écriture : seul
            // compte que NOROOT soit finalement posé.
            const int err = errno;
            const int now = ::prctl(PR_GET_SECUREBITS, 0, 0, 0, 0);
            if (now < 0 || !(now & SECBIT_NOROOT)) {
                errno = err;
                return fail("prctl(PR_SET_SECUREBITS)");
            }
        }

        // 2. Ensemble de bornage : doit précéder cap_set_proc, car
        //    PR_CAPBSET_DROP exige CAP_SETPCAP, que l'étape 3 retire.
        const int last = ::cap_max_bits();
        for (int c = 0; c < last; ++c) {
            if (is_kept(c)) continue;
            if (::prctl(PR_CAPBSET_READ, c, 0, 0, 0) != 1) continue; // déjà absente (ou inconnue)
            if (::prctl(PR_CAPBSET_DROP, c, 0, 0, 0) != 0) {
                const int err = errno;
                // Échec sans conséquence si la capacité a disparu entre-temps ;
                // fatal si elle est toujours dans le bornage.
                if (::prctl(PR_CAPBSET_READ, c, 0, 0, 0) == 1) {
                    errno = err;
                    return fail("prctl(PR_CAPBSET_DROP)");
                }
            }
        }
    }

    // 3. Permitted + effective = exactement les capacités gardées détenues ;
    //    inheritable vide. Ne demande aucun CAP_SETPCAP et retire aussi
    //    CAP_SETPCAP lui-même ainsi que tout excédent.
    cap_t caps = ::cap_init();
    if (!caps) return fail("cap_init");
    const int ntarget = static_cast<int>(target.size());
    if (ntarget > 0 && (::cap_set_flag(caps, CAP_PERMITTED, ntarget, target.data(), CAP_SET) != 0 ||
                        ::cap_set_flag(caps, CAP_EFFECTIVE, ntarget, target.data(), CAP_SET) != 0)) {
        const auto e = fail("cap_set_flag");
        ::cap_free(caps);
        return e;
    }
    if (::cap_set_proc(caps) != 0) {
        const auto e = fail("cap_set_proc");
        ::cap_free(caps);
        return e;
    }
    ::cap_free(caps);

    // 4. Aucune capacité ambiante (ceinture et bretelles : cap_set_proc a déjà
    //    vidé l'héritable, ce qui efface l'ambiant). EINVAL = noyau sans
    //    capacités ambiantes, tolérable.
    if (::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 && errno != EINVAL)
        return fail("prctl(PR_CAP_AMBIENT_CLEAR_ALL)");
    //    Plus d'élévation via execve.
    if (lockdown && ::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return fail("prctl(PR_SET_NO_NEW_PRIVS)");
    return {};
}

bool caps_supported() noexcept { return true; }

#else

std::expected<void, std::string> drop_caps() { return reduce_caps({}, true); }

std::expected<void, std::string> reduce_caps(std::span<const int>, bool) {
    if (::geteuid() != 0) return {};
    return std::unexpected("support capacités absent à la compilation");
}

bool caps_supported() noexcept { return false; }

#endif

} // namespace fw::daemon
