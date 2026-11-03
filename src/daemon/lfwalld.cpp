// lfwalld — démon privilégié : sert un `Service` sur un socket Unix.
//
// Arrêt (SIGTERM/SIGINT) : on cesse de servir et on supprime le socket ;
// aucun programme BPF n'est détaché (résilience 3.6.5).

#include "common/files.hpp"
#include "daemon/control.hpp"
#include "daemon/privileges.hpp"

#include <argparse/argparse.hpp>

#include <grp.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <cerrno>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <print>

namespace {

volatile std::sig_atomic_t stop = 0;
void on_signal(int) { stop = 1; }

} // namespace

int main(int argc, char* argv[]) {
    namespace fs = std::filesystem;
    argparse::ArgumentParser prog("lfwalld");
    prog.add_description("Démon lfwall : service privilégié sur socket Unix.");
    prog.add_argument("--state-dir").default_value(fw::daemon::default_state_dir().string());
    prog.add_argument("--pin-dir").default_value(fw::daemon::default_pin_dir().string());
    prog.add_argument("--bpf-object").default_value(fw::daemon::default_bpf_object().string());
    prog.add_argument("--socket").default_value(std::string("/run/lfwall.sock"));
    prog.add_argument("--group").help("groupe propriétaire du socket (ignoré s'il n'existe pas)");
    try {
        prog.parse_args(argc, argv);
    } catch (const std::exception& e) {
        std::println(stderr, "lfwalld : {}", e.what());
        return 2;
    }

    // Objet BPF lu en mémoire tant qu'on est encore root (avant drop_caps) :
    // lisible même sous un répertoire en mode 700, et échec fermé au démarrage.
    const auto bpf_path = prog.get<std::string>("--bpf-object");
    auto elf = fw::read_file(bpf_path);
    if (!elf) {
        std::println(stderr, "lfwalld : lecture de l'objet BPF {} impossible : {}", bpf_path, elf.error());
        return 1;
    }
    fw::daemon::ServicePaths paths{prog.get<std::string>("--state-dir"), prog.get<std::string>("--pin-dir"), bpf_path};
    paths.bpf_object_elf = std::move(*elf);
    const auto sock_path = prog.get<std::string>("--socket");

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof addr.sun_path) {
        std::println(stderr, "lfwalld : chemin de socket trop long : {}", sock_path);
        return 1;
    }
    std::memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1);

    // Sans SA_RESTART : accept() est interrompu par le signal d'arrêt.
    struct sigaction sa{};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    ::sigaction(SIGTERM, &sa, nullptr);
    ::sigaction(SIGINT, &sa, nullptr);
    ::signal(SIGPIPE, SIG_IGN);

    const fw::Fd lfd(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!lfd) {
        std::println(stderr, "lfwalld : socket : {}", std::strerror(errno));
        return 1;
    }
    ::unlink(sock_path.c_str()); // socket périmé d'une exécution précédente
    // Créé 0600 (umask), puis ouvert au groupe seulement une fois chgrp fait.
    const auto old_umask = ::umask(0177);
    const int brc = ::bind(lfd.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr);
    ::umask(old_umask);
    if (brc != 0) {
        std::println(stderr, "lfwalld : bind {} : {}", sock_path, std::strerror(errno));
        return 1;
    }
    if (::listen(lfd.get(), 16) != 0) {
        std::println(stderr, "lfwalld : listen : {}", std::strerror(errno));
        ::unlink(sock_path.c_str());
        return 1;
    }
    // Groupe optionnel : silencieux si absent ou sans privilège.
    if (prog.is_used("--group")) {
        if (const group* g = ::getgrnam(prog.get<std::string>("--group").c_str());
            g && ::chown(sock_path.c_str(), static_cast<uid_t>(-1), g->gr_gid) == 0)
            ::chmod(sock_path.c_str(), 0660);
    }

    // Socket lié et state prêt : on abandonne tout sauf CAP_BPF/NET_ADMIN/PERFMON
    // (spec 8.1). Échec fermé : un démon trop privilégié ne sert pas.
    if (auto d = fw::daemon::drop_caps(); !d) {
        std::println(stderr, "lfwalld : abandon des capacités impossible : {}", d.error());
        ::unlink(sock_path.c_str());
        return 1;
    }
    // TODO(étape 4) : démarrer les threads (contrôle + ring buffer) APRÈS cette bascule — les capacités sont par thread.

    std::println(stderr, "lfwalld : à l'écoute sur {}", sock_path);

    // TODO(étape 4) : boucle ring buffer sur un autre thread, Service derrière un mutex.
    while (!stop) {
        const fw::Fd conn(::accept4(lfd.get(), nullptr, nullptr, SOCK_CLOEXEC));
        if (!conn) {
            if (errno != EINTR && errno != ECONNABORTED)
                std::println(stderr, "lfwalld : accept : {}", std::strerror(errno));
            continue;
        }
        // Un client muet ne doit pas bloquer le démon (mono-thread).
        const timeval tv{.tv_sec = 5, .tv_usec = 0};
        ::setsockopt(conn.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        ::setsockopt(conn.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

        const auto frame = fw::daemon::recv_frame(conn.get());
        if (!frame) {
            std::println(stderr, "lfwalld : requête rejetée : {}", frame.error());
            continue;
        }
        const auto req = fw::daemon::decode_request(*frame);
        if (!req) {
            std::println(stderr, "lfwalld : requête rejetée : {}", req.error());
            continue;
        }
        fw::daemon::Service svc(paths);
        fw::daemon::Output o;
        int rc;
        try {
            rc = fw::daemon::dispatch(*req, svc, o);
        } catch (const std::exception& e) {
            o.err += std::format("lfwall : erreur interne : {}\n", e.what());
            rc = 1;
        }
        if (auto s = fw::daemon::send_frame(conn.get(), fw::daemon::encode_response(rc, o.out, o.err)); !s)
            std::println(stderr, "lfwalld : réponse non envoyée : {}", s.error());
    }
    ::unlink(sock_path.c_str());
    return 0;
}
