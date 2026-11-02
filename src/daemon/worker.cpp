#include "daemon/worker.hpp"

#include <spawn.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <cerrno>
#include <cstring>
#include <format>

extern char** environ;

namespace fw::daemon {

Worker::Worker(Worker&& o) noexcept : sock_(std::move(o.sock_)), pid_(std::exchange(o.pid_, -1)) {}

Worker& Worker::operator=(Worker&& o) noexcept {
    if (this != &o) {
        reap();
        sock_ = std::move(o.sock_);
        pid_ = std::exchange(o.pid_, -1);
    }
    return *this;
}

Worker::~Worker() {
    reap();
}

void Worker::reap() noexcept {
    sock_ = Fd{}; // ferme la socket : le worker sort sur EOF
    if (pid_ <= 0)
        return;
    // Un worker bloqué dans Luau ne verrait pas l'EOF à temps : on ne l'attend pas.
    ::kill(pid_, SIGKILL);
    int st = 0;
    while (::waitpid(pid_, &st, 0) < 0 && errno == EINTR) {}
    pid_ = -1;
}

std::expected<VerdictMsg, std::string> Worker::inspect(const EventMsg& ev, std::chrono::milliseconds timeout) {
    const auto msg = encode(ev);
    if (!msg)
        return std::unexpected(msg.error());
    if (auto s = send_msg(sock_.get(), *msg); !s)
        return std::unexpected(s.error());
    const auto raw = recv_msg(sock_.get(), timeout);
    if (!raw)
        return std::unexpected(std::format("réponse du worker : {}", raw.error().message));
    if (raw->type != MsgType::Verdict)
        return std::unexpected("réponse du worker : type inattendu");
    auto v = decode_verdict(raw->body);
    if (!v)
        return std::unexpected(std::format("VERDICT invalide : {}", v.error()));
    if (v->req_id != ev.req_id)
        return std::unexpected("VERDICT : req_id inattendu");
    return v;
}

std::expected<Worker, std::string> spawn_worker(const std::string& exe_path, const luau::Script& script,
                                                std::chrono::milliseconds budget, std::size_t mem_limit,
                                                std::chrono::milliseconds ready_timeout) {
    // Les deux extrémités sont CLOEXEC ; seule celle du fils est « décochée » par
    // l'action dup2(fd, fd) de posix_spawn (glibc efface FD_CLOEXEC si fd == newfd).
    int sv[2];
    if (::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) < 0)
        return std::unexpected(std::format("socketpair : {}", std::strerror(errno)));
    Fd parent(sv[0]), child(sv[1]);

    const auto fd_arg = std::to_string(child.get());
    std::vector<char*> argv{const_cast<char*>(exe_path.c_str()), const_cast<char*>("--fd"),
                            const_cast<char*>(fd_arg.c_str()), nullptr};

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, child.get(), child.get());
    pid_t pid = -1;
    const int rc = ::posix_spawn(&pid, exe_path.c_str(), &fa, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&fa);
    if (rc != 0)
        return std::unexpected(std::format("lancement de {} : {}", exe_path, std::strerror(rc)));
    child = Fd{}; // le fils a sa copie
    Worker w(std::move(parent), pid); // le destructeur récoltera le fils en cas d'échec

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
