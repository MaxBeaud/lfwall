#pragma once

// Processus « spawner » : forké avant la chute des capacités de lfwalld, il possède le cycle
// de vie des workers (fork/exec, pidfd, kill, récolte). lfwalld ne garde que la socket de
// chaque worker et une poignée opaque. Dialogue par une socketpair SEQPACKET (« ctrl »).
//
// Format ctrl : u32 len (total, en-tête compris) | u8 type | corps, little-endian.
//   Spawn=1      (lfwalld -> spawner) : corps vide
//   Kill=2       (lfwalld -> spawner) : u64 handle
//   SpawnReply=3 (spawner -> lfwalld) : u64 handle + fd du worker en SCM_RIGHTS
//   SpawnFail=4  (spawner -> lfwalld) : message d'erreur (texte)

#include "daemon/worker.hpp"

#include <sys/types.h>

#include <chrono>
#include <cstdint>
#include <expected>
#include <mutex>
#include <string>

namespace fw::daemon {

class Spawner {
public:
    // Fork du processus spawner. À appeler tôt (avant les threads et la chute des capacités).
    // target_user : accepté mais pas encore appliqué (3c-2b-ii).
    [[nodiscard]] static std::expected<Spawner, std::string> start(std::string inspect_exe,
                                                                    std::string target_user = "");

    Spawner(Spawner&& o) noexcept;
    Spawner& operator=(Spawner&&) = delete("les Worker gardent un pointeur vers le Spawner");
    Spawner(const Spawner&) = delete("un spawner a un propriétaire unique");
    Spawner& operator=(const Spawner&) = delete("un spawner a un propriétaire unique");
    // Ferme ctrl (le spawner tue les workers restants et sort), puis waitpid.
    ~Spawner();

    // SPAWN + réception du fd (SCM_RIGHTS), puis INIT et attente de READY.
    // Le Spawner ne doit plus être déplacé tant que des Worker existent.
    [[nodiscard]] std::expected<Worker, std::string>
    spawn(const luau::Script& script, std::chrono::milliseconds budget = std::chrono::milliseconds(50),
          std::size_t mem_limit = luau::Inspector::default_memory_limit,
          std::chrono::milliseconds ready_timeout = std::chrono::milliseconds(10000));

    // KILL au mieux (SIGKILL via pidfd côté spawner).
    void kill(std::uint64_t handle) noexcept;

private:
    Spawner(Fd ctrl, pid_t pid) noexcept : ctrl_(std::move(ctrl)), pid_(pid) {}
    Fd ctrl_;
    pid_t pid_ = -1;
    std::mutex mu_; // sérialise les échanges sur ctrl (spawn = requête + réponse)
};

// Boucle du processus spawner (exposée pour les tests ; ne retourne qu'à l'EOF de ctrl).
void run_spawner_loop(int ctrl_fd, const std::string& inspect_exe, const std::string& target_user);

} // namespace fw::daemon
