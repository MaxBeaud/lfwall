#include "daemon/seccomp.hpp"

#include <cerrno>
#include <cstring>
#include <format>

#ifdef LFWALL_HAVE_SECCOMP
#include <seccomp.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#endif

namespace fw::daemon {

#ifdef LFWALL_HAVE_SECCOMP

namespace {

// Libère le contexte seccomp quelle que soit la sortie.
struct Ctx {
    scmp_filter_ctx ctx;
    ~Ctx() {
        if (ctx)
            seccomp_release(ctx);
    }
};

std::string errmsg(const char* what, int rc) {
    return std::format("{} : {}", what, std::strerror(-rc));
}

// Syscall inconnu sur cette architecture (__NR_x < 0, p. ex. open sur arm64) : ignoré.
std::expected<void, std::string> deny(scmp_filter_ctx ctx, int nr, const char* name) {
    if (nr < 0)
        return {};
    if (const int rc = seccomp_rule_add(ctx, SCMP_ACT_KILL_PROCESS, nr, 0); rc < 0)
        return std::unexpected(errmsg(name, rc));
    return {};
}

// Refuse le syscall uniquement si l'argument 2 (prot) contient PROT_EXEC.
std::expected<void, std::string> deny_exec_prot(scmp_filter_ctx ctx, int nr, const char* name) {
    if (nr < 0)
        return {};
    if (const int rc = seccomp_rule_add(ctx, SCMP_ACT_KILL_PROCESS, nr, 1,
                                        SCMP_A2(SCMP_CMP_MASKED_EQ, PROT_EXEC, PROT_EXEC));
        rc < 0)
        return std::unexpected(errmsg(name, rc));
    return {};
}

} // namespace

std::expected<void, std::string> lock_down() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return std::unexpected(std::format("PR_SET_NO_NEW_PRIVS : {}", std::strerror(errno)));

    // Non « dumpable » : un worker tué par SIGSYS (SCMP_ACT_KILL_PROCESS) ne
    // produit alors aucun core — ni fuite sur disque des slices de paquets et
    // de l'état Luau, ni notification de crash du bureau. Défense en profondeur,
    // best-effort (un échec ici n'est pas un trou de sécurité justifiant un refus).
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);

    Ctx c{seccomp_init(SCMP_ACT_ALLOW)};
    if (!c.ctx)
        return std::unexpected("seccomp_init a échoué");

#define FW_DENY(sys)                                                                                                   \
    if (auto r = deny(c.ctx, SCMP_SYS(sys), #sys); !r)                                                                 \
    return r

    // Ouverture de fichiers.
    FW_DENY(open);
    FW_DENY(openat);
    FW_DENY(openat2);
    // Nouveaux sockets (le socketpair IPC existe déjà ; send/recv/sendmsg/recvmsg/read/write restent permis).
    FW_DENY(socket);
    FW_DENY(connect);
    FW_DENY(bind);
    FW_DENY(listen);
    FW_DENY(accept);
    FW_DENY(accept4);
    // Exec / processus / signaux.
    FW_DENY(execve);
    FW_DENY(execveat);
    FW_DENY(fork);
    FW_DENY(vfork);
    FW_DENY(ptrace);
    FW_DENY(kill);
    FW_DENY(tgkill);
    FW_DENY(tkill);
    // Pas de pidfd : un worker compromis ne doit pouvoir signaler ni ses frères ni personne.
    FW_DENY(pidfd_open);
    FW_DENY(pidfd_send_signal);
    // Pas d'io_uring : fournit son propre openat/read/write, contournerait
    // les refus ci-dessus (D20 durcissement).
    FW_DENY(io_uring_setup);
    FW_DENY(io_uring_register);
    FW_DENY(io_uring_enter);
#undef FW_DENY

    // Mémoire exécutable : le CodeGen a déjà tourné avant le verrouillage.
    if (auto r = deny_exec_prot(c.ctx, SCMP_SYS(mmap), "mmap"); !r)
        return r;
    if (auto r = deny_exec_prot(c.ctx, SCMP_SYS(mprotect), "mprotect"); !r)
        return r;

    if (const int rc = seccomp_load(c.ctx); rc < 0)
        return std::unexpected(errmsg("seccomp_load", rc));
    return {};
}

#else

std::expected<void, std::string> lock_down() {
    return std::unexpected("support seccomp absent à la compilation");
}

#endif

} // namespace fw::daemon
