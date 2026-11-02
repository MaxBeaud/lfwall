#pragma once

// Côté parent : lancement et pilotage d'un worker d'inspection (`lfwall-inspect`).
// Pas de privilège ici : un utilisateur cible optionnel viendra dans un chunk ultérieur.

#include "common/fd.hpp"
#include "daemon/worker_proto.hpp"

#include <sys/types.h>

#include <chrono>
#include <expected>
#include <string>

namespace fw::daemon {

class Worker {
public:
    Worker(Fd sock, pid_t pid) noexcept : sock_(std::move(sock)), pid_(pid) {}
    Worker(Worker&& o) noexcept;
    Worker& operator=(Worker&& o) noexcept;
    Worker(const Worker&) = delete("un worker a un propriétaire unique");
    Worker& operator=(const Worker&) = delete("un worker a un propriétaire unique");
    // Ferme la socket (le worker sort sur EOF), tue au besoin, puis récolte le fils.
    ~Worker();

    [[nodiscard]] pid_t pid() const noexcept { return pid_; }
    [[nodiscard]] int fd() const noexcept { return sock_.get(); }

    // Envoie un EVENT et attend le VERDICT correspondant (req_id vérifié).
    [[nodiscard]] std::expected<VerdictMsg, std::string> inspect(const EventMsg& ev,
                                                                  std::chrono::milliseconds timeout = std::chrono::milliseconds(2000));

private:
    void reap() noexcept;
    Fd sock_;
    pid_t pid_ = -1;
};

// socketpair SEQPACKET, posix_spawn de `exe_path --fd N`, envoi d'INIT, attente de READY.
[[nodiscard]] std::expected<Worker, std::string>
spawn_worker(const std::string& exe_path, const luau::Script& script,
             std::chrono::milliseconds budget = std::chrono::milliseconds(50),
             std::size_t mem_limit = luau::Inspector::default_memory_limit,
             std::chrono::milliseconds ready_timeout = std::chrono::milliseconds(10000));

} // namespace fw::daemon
