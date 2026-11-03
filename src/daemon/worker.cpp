#include "daemon/worker.hpp"

#include "daemon/spawner.hpp"

#include <format>

namespace fw::daemon {

Worker::Worker(Worker&& o) noexcept
    : sock_(std::move(o.sock_)), handle_(o.handle_), spawner_(std::exchange(o.spawner_, nullptr)) {}

Worker& Worker::operator=(Worker&& o) noexcept {
    if (this != &o) {
        release();
        sock_ = std::move(o.sock_);
        handle_ = o.handle_;
        spawner_ = std::exchange(o.spawner_, nullptr);
    }
    return *this;
}

Worker::~Worker() {
    release();
}

void Worker::release() noexcept {
    sock_ = Fd{}; // ferme la socket : le worker sort sur EOF
    // Un worker bloqué dans Luau ne verrait pas l'EOF à temps : le spawner le tue (pidfd).
    if (spawner_)
        spawner_->kill(handle_);
    spawner_ = nullptr;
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

} // namespace fw::daemon
