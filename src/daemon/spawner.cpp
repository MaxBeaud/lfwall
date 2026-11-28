#include "daemon/spawner.hpp"

#include "daemon/privileges.hpp"

#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <sys/prctl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <array>
#include <bit>
#include <climits>
#include <linux/capability.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <format>
#include <map>
#include <span>
#include <vector>

namespace fw::daemon {

namespace {

// Wrappers glibc absents à l'édition de liens ici : appels système directs (pidfd, pas de pid).
int pidfd_open(pid_t pid, unsigned flags) {
    return static_cast<int>(::syscall(SYS_pidfd_open, pid, flags));
}
int pidfd_send_signal(int pidfd, int sig) {
    return static_cast<int>(::syscall(SYS_pidfd_send_signal, pidfd, sig, nullptr, 0u));
}

int close_range_(unsigned first, unsigned last) {
    return static_cast<int>(::syscall(SYS_close_range, first, last, 0u));
}

// Ferme tous les fds sauf 0, 1, 2 et `keep` (si keep > 2). EINVAL sur plage vide ignoré.
void close_fds_except(int keep) {
    if (keep > 3)
        (void)close_range_(3, static_cast<unsigned>(keep - 1));
    if (keep >= 3)
        (void)close_range_(static_cast<unsigned>(keep + 1), ~0u);
    else
        (void)close_range_(3, ~0u);
}

enum class CtrlType : std::uint8_t { Spawn = 1, Kill = 2, SpawnReply = 3, SpawnFail = 4 };

constexpr std::size_t ctrl_header = 5;       // u32 len + u8 type
constexpr std::size_t ctrl_max = 512;        // borne dure d'un message ctrl

void put_u32(std::vector<std::uint8_t>& b, std::uint32_t v) {
    for (int i = 0; i < 4; ++i)
        b.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}
void put_u64(std::vector<std::uint8_t>& b, std::uint64_t v) {
    for (int i = 0; i < 8; ++i)
        b.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}
std::uint64_t get_u64(std::span<const std::uint8_t> p) {
    std::uint64_t v = 0;
    for (std::size_t i = 0; i < 8; ++i)
        v |= static_cast<std::uint64_t>(p[i]) << (8 * i);
    return v;
}

std::vector<std::uint8_t> make_msg(CtrlType t, std::span<const std::uint8_t> body) {
    std::vector<std::uint8_t> m;
    put_u32(m, static_cast<std::uint32_t>(ctrl_header + body.size()));
    m.push_back(static_cast<std::uint8_t>(t));
    m.insert(m.end(), body.begin(), body.end());
    return m;
}

// Envoie un message ctrl, avec éventuellement un fd en SCM_RIGHTS.
bool send_ctrl(int sock, const std::vector<std::uint8_t>& m, int pass_fd = -1) {
    iovec iov{const_cast<std::uint8_t*>(m.data()), m.size()};
    msghdr mh{};
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(int))] = {};
    if (pass_fd >= 0) {
        mh.msg_control = cbuf;
        mh.msg_controllen = sizeof cbuf;
        cmsghdr* c = CMSG_FIRSTHDR(&mh);
        c->cmsg_level = SOL_SOCKET;
        c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        // Borne prouvée : cbuf fait CMSG_SPACE(sizeof(int)) et cmsg_len vaut
        // CMSG_LEN(sizeof(int)) — la zone de données fait exactement sizeof(int).
#pragma clang unsafe_buffer_usage begin
        std::memcpy(CMSG_DATA(c), &pass_fd, sizeof(int));
#pragma clang unsafe_buffer_usage end
    }
    for (;;) {
        const ssize_t n = ::sendmsg(sock, &mh, MSG_NOSIGNAL);
        if (n == static_cast<ssize_t>(m.size()))
            return true;
        if (n < 0 && errno == EINTR)
            continue;
        return false;
    }
}

struct CtrlIn {
    CtrlType type{};
    std::vector<std::uint8_t> body;
    Fd fd; // fd reçu (au plus un)
};
enum class CtrlErr { Eof, Bad, Io };

// Reçoit un message ctrl ; tout fd reçu est repris dans un Fd (CLOEXEC), même si le message est rejeté.
std::expected<CtrlIn, CtrlErr> recv_ctrl(int sock) {
    std::array<std::uint8_t, ctrl_max + 1> buf;
    iovec iov{buf.data(), buf.size()};
    msghdr mh{};
    mh.msg_iov = &iov;
    mh.msg_iovlen = 1;
    alignas(cmsghdr) char cbuf[CMSG_SPACE(sizeof(int) * 4)] = {};
    mh.msg_control = cbuf;
    mh.msg_controllen = sizeof cbuf;
    ssize_t n;
    do {
        n = ::recvmsg(sock, &mh, MSG_CMSG_CLOEXEC);
    } while (n < 0 && errno == EINTR);
    if (n < 0)
        return std::unexpected(errno == ECONNRESET ? CtrlErr::Eof : CtrlErr::Io);

    CtrlIn in;
    bool extra = false;
    for (cmsghdr* c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS)
            continue;
        const std::size_t cnt = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        // Borne prouvée : cnt est dérivé de cmsg_len, écrit par le noyau, et
        // cbuf fait CMSG_SPACE(sizeof(int) * 4) — au plus 4 fd reçus.
#pragma clang unsafe_buffer_usage begin
        for (std::size_t i = 0; i < cnt; ++i) {
            int fd;
            std::memcpy(&fd, CMSG_DATA(c) + i * sizeof(int), sizeof fd);
            if (in.fd)
                ::close(fd), extra = true;
            else
                in.fd = Fd(fd);
        }
#pragma clang unsafe_buffer_usage end
    }
    if (n == 0)
        return std::unexpected(CtrlErr::Eof);
    if (extra || (mh.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || static_cast<std::size_t>(n) < ctrl_header ||
        static_cast<std::size_t>(n) > ctrl_max)
        return std::unexpected(CtrlErr::Bad);
    // Vue bornée sur les octets réellement reçus (n ≤ ctrl_max).
    const std::span<const std::uint8_t> got{buf};
    const std::uint32_t len = static_cast<std::uint32_t>(got[0]) | static_cast<std::uint32_t>(got[1]) << 8 |
                              static_cast<std::uint32_t>(got[2]) << 16 | static_cast<std::uint32_t>(got[3]) << 24;
    if (len != static_cast<std::size_t>(n))
        return std::unexpected(CtrlErr::Bad);
    in.type = static_cast<CtrlType>(got[4]);
    const auto body = got.subspan(ctrl_header, static_cast<std::size_t>(n) - ctrl_header);
    in.body.assign(body.begin(), body.end());
    return in;
}

void fail_reply(int ctrl, const std::string& why) {
    // Vue d'octets bornée par la chaîne, plafonnée à 200 o.
    const auto bytes = std::as_bytes(std::span{why}).first(std::min<std::size_t>(why.size(), 200));
    (void)send_ctrl(ctrl, make_msg(CtrlType::SpawnFail, std::bit_cast<std::span<const std::uint8_t>>(bytes)));
}

void reap(int pidfd) {
    siginfo_t si{};
    while (::waitid(P_PIDFD, static_cast<id_t>(pidfd), &si, WEXITED) < 0 && errno == EINTR) {}
}

} // namespace

// ---------------------------------------------------------------- processus spawner

void run_spawner_loop(int ctrl, const std::string& inspect_exe, const std::string& target_user) {
    // H1: refuse to spawn workers as uid 0 when the spawner itself runs as root.
    if (target_user.empty() && ::geteuid() == 0) {
        std::fprintf(stderr, "lfwall-spawner : --user requis en tant que root (refus de workers uid 0)\n");
        return;
    }
    uid_t tuid = 0;
    gid_t tgid = 0;
    if (!target_user.empty()) {
        passwd pw{}, *res = nullptr;
        char buf[4096];
        const int rc = ::getpwnam_r(target_user.c_str(), &pw, buf, sizeof buf, &res);
        if (rc != 0 || !res) {
            std::fprintf(stderr, "lfwall-spawner : utilisateur cible « %s » introuvable\n", target_user.c_str());
            return;
        }
        if (res->pw_uid == 0) {
            std::fprintf(stderr, "lfwall-spawner : utilisateur cible « %s » est uid 0 : refusé\n", target_user.c_str());
            return;
        }
        tuid = res->pw_uid;
        tgid = res->pw_gid;
    }
    const bool drop_priv = !target_user.empty() && tuid != ::geteuid();
    std::map<std::uint64_t, Fd> workers; // handle -> pidfd
    std::uint64_t next_handle = 1;

    const auto spawn_one = [&] {
        int sv[2];
        if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0) {
            fail_reply(ctrl, std::format("socketpair : {}", std::strerror(errno)));
            return;
        }
        Fd parent(sv[0]), child(sv[1]);
        const pid_t pid = ::fork();
        if (pid < 0) {
            fail_reply(ctrl, std::format("fork : {}", std::strerror(errno)));
            return;
        }
        if (pid == 0) {
            const int fd = child.get();
            // Abandon des droits (ordre : groupes, gid, uid), vérifié ; jamais d'exec avec ceux du spawner.
            if (drop_priv) {
                if (::setgroups(0, nullptr) != 0 || ::setresgid(tgid, tgid, tgid) != 0 ||
                    ::setresuid(tuid, tuid, tuid) != 0)
                    ::_exit(127);
                uid_t r, e, sv_;
                gid_t gr, ge, gs;
                if (::getresuid(&r, &e, &sv_) != 0 || ::getresgid(&gr, &ge, &gs) != 0 || r != tuid || e != tuid ||
                    sv_ != tuid || gr != tgid || ge != tgid || gs != tgid)
                    ::_exit(127);
            }
            // Verrouillage, toujours : pas d'ambiant, pas d'élévation, mort avec le spawner.
            if (::prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) != 0 && errno != EINVAL)
                ::_exit(127);
            if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
                ::_exit(127);
            if (::prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || ::getppid() == 1)
                ::_exit(127);
            // Ferme pidfds des frères et fds égarés : ne reste que 0-2 et la socket du worker.
            close_fds_except(fd);
            // H1: redirect stdin/stdout to /dev/null so workers never inherit
            // controlling ttys or parent pipes (keep stderr for diagnostics).
            if (const int devnull = ::open("/dev/null", O_RDWR | O_CLOEXEC); devnull >= 0) {
                if (fd != STDIN_FILENO)
                    (void)::dup2(devnull, STDIN_FILENO);
                if (fd != STDOUT_FILENO)
                    (void)::dup2(devnull, STDOUT_FILENO);
                if (devnull > STDERR_FILENO && devnull != fd)
                    ::close(devnull);
            } else {
                ::_exit(127);
            }
            const int fl = ::fcntl(fd, F_GETFD);
            if (fl < 0 || ::fcntl(fd, F_SETFD, fl & ~FD_CLOEXEC) < 0)
                ::_exit(127);
            const auto fd_arg = std::to_string(fd);
            ::execl(inspect_exe.c_str(), "lfwall-inspect", "--fd", fd_arg.c_str(), static_cast<char*>(nullptr));
            ::_exit(127);
        }
        child = Fd{};
        const int pfd = pidfd_open(pid, 0);
        if (pfd < 0) {
            // Sans pidfd on ne tolère pas de worker : pas de repli sur le pid.
            const int e = errno;
            ::kill(pid, SIGKILL); // le fils vient d'être créé par nous, pas encore récolté : pas de course
            int st;
            while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
            fail_reply(ctrl, std::format("pidfd_open : {}", std::strerror(e)));
            return;
        }
        const std::uint64_t h = next_handle++;
        std::vector<std::uint8_t> body;
        put_u64(body, h);
        if (!send_ctrl(ctrl, make_msg(CtrlType::SpawnReply, body), parent.get())) {
            pidfd_send_signal(pfd, SIGKILL);
            Fd p(pfd);
            reap(pfd);
            return;
        }
        workers.emplace(h, Fd(pfd));
    };

    for (;;) {
        std::vector<pollfd> pfds{{ctrl, POLLIN, 0}};
        std::vector<std::uint64_t> hs;
        for (const auto& [h, fd] : workers) {
            pfds.push_back({fd.get(), POLLIN, 0});
            hs.push_back(h);
        }
        if (::poll(pfds.data(), pfds.size(), -1) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        // Workers sortis : récolte puis oubli.
        for (std::size_t i = 0; i < hs.size(); ++i) {
            if (pfds[i + 1].revents & (POLLIN | POLLERR | POLLHUP)) {
                reap(workers.at(hs[i]).get());
                workers.erase(hs[i]);
            }
        }
        if (pfds[0].revents == 0)
            continue;
        const auto m = recv_ctrl(ctrl);
        if (!m)
            break; // EOF, erreur ou message mal formé : on arrête tout (défense)
        switch (m->type) {
        case CtrlType::Spawn:
            if (!m->body.empty() || m->fd)
                goto stop;
            spawn_one();
            break;
        case CtrlType::Kill:
            if (m->body.size() != 8 || m->fd)
                goto stop;
            if (const auto it = workers.find(get_u64(m->body)); it != workers.end())
                pidfd_send_signal(it->second.get(), SIGKILL); // la récolte vient via le pidfd
            break;
        default:
            goto stop;
        }
    }
stop:
    for (auto& [h, fd] : workers) {
        pidfd_send_signal(fd.get(), SIGKILL);
        reap(fd.get());
    }
    workers.clear();
}

// ---------------------------------------------------------------- côté lfwalld

std::expected<Spawner, std::string> Spawner::start(std::string inspect_exe, std::string target_user) {
    int sv[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0)
        return std::unexpected(std::format("socketpair : {}", std::strerror(errno)));
    Fd parent(sv[0]), child(sv[1]);
    const pid_t pid = ::fork();
    if (pid < 0)
        return std::unexpected(std::format("fork : {}", std::strerror(errno)));
    if (pid == 0) {
        parent = Fd{};
        // Le spawner ne garde que de quoi setuid ses workers et les signaler. Pas de no_new_privs
        // ici (ses fils doivent pouvoir setuid) ; sans effet non-root ou sans libcap.
        constexpr int keep[] = {CAP_SETUID, CAP_SETGID, CAP_KILL};
        if (const auto r = reduce_caps(keep, false); !r) {
            std::fprintf(stderr, "lfwall-spawner : %s\n", r.error().c_str());
            ::_exit(1);
        }
        if (::prctl(PR_SET_PDEATHSIG, SIGKILL) != 0 || ::getppid() == 1)
            ::_exit(1);
        close_fds_except(child.get());
        run_spawner_loop(child.get(), inspect_exe, target_user);
        ::_exit(0);
    }
    return Spawner(std::move(parent), pid);
}

Spawner::Spawner(Spawner&& o) noexcept : ctrl_(std::move(o.ctrl_)), pid_(std::exchange(o.pid_, -1)) {}

Spawner::~Spawner() {
    ctrl_ = Fd{}; // EOF : le spawner tue ses workers restants et sort
    if (pid_ > 0) {
        int st = 0;
        while (::waitpid(pid_, &st, 0) < 0 && errno == EINTR) {}
    }
}

void Spawner::kill(std::uint64_t handle) noexcept {
    std::vector<std::uint8_t> body;
    put_u64(body, handle);
    std::lock_guard lk(mu_);
    if (ctrl_)
        (void)send_ctrl(ctrl_.get(), make_msg(CtrlType::Kill, body));
}

std::expected<Worker, std::string> Spawner::spawn(const luau::Script& script, std::chrono::milliseconds budget,
                                                  std::size_t mem_limit, std::chrono::milliseconds ready_timeout) {
    Fd wfd;
    std::uint64_t handle = 0;
    {
        std::lock_guard lk(mu_);
        if (!ctrl_)
            return std::unexpected("spawner indisponible");
        if (!send_ctrl(ctrl_.get(), make_msg(CtrlType::Spawn, {})))
            return std::unexpected(std::format("SPAWN : {}", std::strerror(errno)));
        pollfd p{ctrl_.get(), POLLIN, 0};
        int rc;
        do {
            rc = ::poll(&p, 1, static_cast<int>(ready_timeout.count()));
        } while (rc < 0 && errno == EINTR);
        if (rc == 0)
            return std::unexpected("SPAWN : délai dépassé");
        if (rc < 0)
            return std::unexpected(std::format("SPAWN : poll : {}", std::strerror(errno)));
        auto r = recv_ctrl(ctrl_.get());
        if (!r)
            return std::unexpected(r.error() == CtrlErr::Eof ? "SPAWN : spawner terminé" : "SPAWN : réponse illisible");
        if (r->type == CtrlType::SpawnFail)
            return std::unexpected(std::format("SPAWN : {}", std::string(r->body.begin(), r->body.end())));
        if (r->type != CtrlType::SpawnReply || r->body.size() != 8 || !r->fd)
            return std::unexpected("SPAWN : réponse inattendue");
        handle = get_u64(r->body);
        wfd = std::move(r->fd);
    }
    Worker w(std::move(wfd), handle, this); // le destructeur tuera le worker en cas d'échec

    InitMsg init{.budget_ms = static_cast<std::uint32_t>(budget.count()), .mem_limit = mem_limit,
                 .bytecode = script.bytecode};
    const auto msg = encode(init);
    if (!msg)
        return std::unexpected(std::format("INIT : {}", msg.error()));
    if (auto s = send_msg(w.fd(), *msg); !s)
        return std::unexpected(std::format("INIT : {}", s.error()));

    const auto raw = recv_msg(w.fd(), ready_timeout);
    if (!raw)
        return std::unexpected(std::format("attente de READY : {}", raw.error().message));
    if (raw->type != MsgType::Ready)
        return std::unexpected("attente de READY : type inattendu");
    const auto ready = decode_ready(raw->body);
    if (!ready)
        return std::unexpected(std::format("READY invalide : {}", ready.error()));
    if (!ready->ok)
        return std::unexpected(std::format("worker non prêt : {}", ready->err));
    return w;
}

} // namespace fw::daemon
