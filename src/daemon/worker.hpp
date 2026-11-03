#pragma once

// Côté parent : pilotage d'un worker d'inspection (`lfwall-inspect`).
// Le processus du worker appartient au spawner (voir spawner.hpp) : lfwalld ne détient
// que la socket et une poignée opaque servant à demander sa mort.

#include "common/fd.hpp"
#include "daemon/worker_proto.hpp"

#include <chrono>
#include <cstdint>
#include <expected>
#include <string>

namespace fw::daemon {

class Spawner;

class Worker {
public:
    Worker(Fd sock, std::uint64_t handle, Spawner* spawner) noexcept
        : sock_(std::move(sock)), handle_(handle), spawner_(spawner) {}
    Worker(Worker&& o) noexcept;
    Worker& operator=(Worker&& o) noexcept;
    Worker(const Worker&) = delete("un worker a un propriétaire unique");
    Worker& operator=(const Worker&) = delete("un worker a un propriétaire unique");
    // Ferme la socket puis demande au spawner de tuer le worker (pas de waitpid : le
    // spawner est le père). Le Spawner doit survivre au Worker.
    ~Worker();

    [[nodiscard]] std::uint64_t handle() const noexcept { return handle_; }
    [[nodiscard]] int fd() const noexcept { return sock_.get(); }

    // Envoie un EVENT et attend le VERDICT correspondant (req_id vérifié).
    [[nodiscard]] std::expected<VerdictMsg, std::string> inspect(const EventMsg& ev,
                                                                  std::chrono::milliseconds timeout = std::chrono::milliseconds(2000));

private:
    void release() noexcept;
    Fd sock_;
    std::uint64_t handle_ = 0;
    Spawner* spawner_ = nullptr; // non possédé
};

} // namespace fw::daemon
