#include "daemon/seccomp.hpp"

#include <cerrno>
#include <cstring>
#include <format>
#include <vector>

#ifdef LFWALL_HAVE_SECCOMP
#include <fcntl.h>
#include <seccomp.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#endif

namespace fw::daemon {

// Verrouillage seccomp du worker d'inspection (8.1) — modèle à deux niveaux
// (S9) :
//
//  1. lock_down() : denylist KILL_PROCESS — open*, socket*, exec*, pidfd*,
//     io_uring, bpf(), process_vm_*, userfaultfd, mmap/mprotect PROT_EXEC ;
//  2. apply_worker_allowlist() : défaut EPERM hors du profil exact de la
//     boucle d'événements (E/S socketpair, horloges, allocateur glibc),
//     fermant tout « futur syscall » imprévu.
//
// Les filtres s'empilent : entre filtres, l'action la plus sévère gagne — le
// KILL de la passe 1 reste prioritaire sur l'ALLOW de la passe 2, et un
// syscall hors allowlist reçoit EPERM de la passe 2 (repérable en test,
// tests/main.cpp). Aucun repli silencieux : échec d'installation = le worker
// sort, la remontée prend la policy de la chaîne (fail-closed, 3.6).
//
// Les deux listes sont déclarées par NOM (résolu à l'installation par
// seccomp_syscall_resolve_name) : un syscall non supporté sur l'architecture
// courante (nr < 0) est ignoré — il n'existe pas, un appel serait de toute
// façon un ENOSYS du noyau — et les tests vérifient que chaque nom se résout
// bien (pas de typo silencieuse).

// --- Source de vérité partagée avec les tests (noms libseccomp, 8.1/S9) -----

// Passe 1 : syscalls tués (KILL_PROCESS).
std::vector<const char*> denylist_syscalls() {
    return {
        // Ouverture de fichiers.
        "open", "openat", "openat2",
        // Création de sockets / points d'entrée réseau (le socketpair IPC
        // préexiste ; send/recv/sendmsg/recvmsg/read/write restent permis).
        "socket", "connect", "bind", "listen", "accept", "accept4",
        // Sous-système BPF : le worker n'a jamais à y toucher (S9).
        "bpf",
        // Exec / processus / signaux.
        "execve", "execveat", "fork", "vfork", "ptrace", "kill", "tgkill", "tkill",
        // Pas de pidfd : un worker compromis ne doit signaler ni ses frères ni personne.
        "pidfd_open", "pidfd_send_signal",
        // S9 : process_vm_readv/writev — lecture/écriture directe de la
        // mémoire de lfwalld (configuration, chemins de contrôle) par un
        // worker RCE'd : refus par nom.
        "process_vm_readv", "process_vm_writev",
        // S9 : userfaultfd — vecteur TOCTOU/pagetable, aucun usage légitime ici.
        "userfaultfd",
        // Pas d'io_uring : fournit son propre openat/read/write, contournerait
        // les refus ci-dessus (D20 durcissement).
        "io_uring_setup", "io_uring_register", "io_uring_enter",
    };
}

// Passe 2 (profil de la boucle d'événements du worker, 8.1).
std::vector<const char*> worker_allowlist_syscalls() {
    return {
        // E/S sur le socketpair préexistant + stderr (worker_proto.cpp,
        // inspect_worker.cpp : send/recv sont des wrappers libc de
        // sendto/recvfrom ; MSG_PEEK/MSG_TRUNC sur SEQPACKET).
        "read",   "write",      "writev",          "readv",        "send",        "recv",       "sendto",
        "recvfrom", "sendmsg",  "recvmsg",         "poll",         "ppoll",       "epoll_wait", "epoll_pwait",
        "epoll_create1", "epoll_ctl", "fcntl",      "close",
        // Cycle de vie : EOF = exit_group ; le spawner envoie SIGKILL (pidfd).
        "exit",   "exit_group", "rt_sigreturn",    "rt_sigprocmask", "rt_sigaction",
        // Horloge / sommeil / synchronisation (interrupt + budget Luau, 3.6 ;
        // futex : mutex/allocateur glibc).
        "clock_gettime", "clock_nanosleep", "nanosleep", "gettimeofday", "futex",
        // Questions d'identité (pid/tid en logs, méta).
        "getpid", "gettid",     "getuid",          "geteuid",      "getppid",
        // Allocateur glibc + VM Luau : tout est R|W anonyme ; mmap/mprotect
        // PROT_EXEC restent tués par la passe 1 (KILL l'emporte sur ALLOW).
        "brk",    "mmap",       "munmap",          "mprotect",     "mremap",      "madvise",
    };
}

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

// Autorise un syscall dans le filtre allowlist (passe 2, défaut EPERM).
std::expected<void, std::string> allow(scmp_filter_ctx ctx, int nr, const char* name) {
    if (nr < 0)
        return {};
    if (const int rc = seccomp_rule_add(ctx, SCMP_ACT_ALLOW, nr, 0); rc < 0)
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

// Résout les noms en numéros d'appels système pour l'architecture courante.
std::vector<int> resolve(const std::vector<const char*>& names) {
    std::vector<int> out;
    out.reserve(names.size());
    for (const char* n : names)
        out.push_back(seccomp_syscall_resolve_name(n));
    return out;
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

    // --- Passe 1 : denylist (S9 : conservée, élargie à bpf/process_vm_*/uffd).
    Ctx c{seccomp_init(SCMP_ACT_ALLOW)};
    if (!c.ctx)
        return std::unexpected("seccomp_init a échoué");
    for (const int nr : resolve(denylist_syscalls()))
        if (auto r = deny(c.ctx, nr, "<deny>"); !r)
            return r;

    // Mémoire exécutable : le CodeGen a déjà tourné avant le verrouillage.
    if (auto r = deny_exec_prot(c.ctx, SCMP_SYS(mmap), "mmap"); !r)
        return r;
    if (auto r = deny_exec_prot(c.ctx, SCMP_SYS(mprotect), "mprotect"); !r)
        return r;

    if (const int rc = seccomp_load(c.ctx); rc < 0)
        return std::unexpected(errmsg("seccomp_load", rc));
    return {};
}

std::expected<void, std::string> apply_worker_allowlist() {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return std::unexpected(std::format("PR_SET_NO_NEW_PRIVS : {}", std::strerror(errno)));

    // --- Passe 2 (two-tier S9) : allowlist ----------------------------------
    // Empilée SUR la denylist : un syscall hors liste → EPERM (pour le
    // worker), les KILL de la passe 1 restant prioritaires (le verdict le
    // plus sévère gagne entre filtres).
    Ctx a{seccomp_init(SCMP_ACT_ERRNO(EPERM))};
    if (!a.ctx)
        return std::unexpected("seccomp_init (allowlist) a échoué");
    for (const char* name : worker_allowlist_syscalls()) {
        const int nr = seccomp_syscall_resolve_name(name);
        if (nr < 0)
            continue;
        // H1: restrict fcntl() to safe descriptor queries (never F_SETOWN /
        // F_SETOWN_EX / F_SETSIG / F_SETFL+O_ASYNC which can signal arbitrary PIDs).
        if (std::string_view{name} == "fcntl") {
            for (const scmp_datum_t cmd : {static_cast<scmp_datum_t>(F_GETFD), static_cast<scmp_datum_t>(F_SETFD),
                                           static_cast<scmp_datum_t>(F_GETFL)}) {
                if (const int rc = seccomp_rule_add(a.ctx, SCMP_ACT_ALLOW, nr, 1, SCMP_A1(SCMP_CMP_EQ, cmd)); rc < 0)
                    return std::unexpected(errmsg("fcntl", rc));
            }
            continue;
        }
        if (auto r = allow(a.ctx, nr, name); !r)
            return r;
    }

    if (const int rc = seccomp_load(a.ctx); rc < 0)
        return std::unexpected(errmsg("seccomp_load (allowlist)", rc));
    return {};
}

#else

std::expected<void, std::string> lock_down() {
    return std::unexpected("support seccomp absent à la compilation");
}

std::expected<void, std::string> apply_worker_allowlist() {
    return std::unexpected("support seccomp absent à la compilation");
}

#endif

} // namespace fw::daemon
