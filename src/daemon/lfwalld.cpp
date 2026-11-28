// lfwalld — démon privilégié : sert un `Service` sur un socket Unix et fait
// tourner le slow path d'inspection (3.6, 8.1).
//
// Fils (tous démarrés APRÈS l'abandon des capacités, qui sont par thread) :
//   - contrôle : boucle accept du socket ; chaque requête est servie derrière
//     un mutex (deux déploiements concurrents ne doivent jamais se croiser) ;
//   - slow path : ring buffer `lfw_events` → workers Luau → `lfw_verdicts`.
//
// Arrêt (SIGTERM/SIGINT, sigwait dans le fil principal) : on cesse de servir,
// on tue les workers et on supprime le socket ; aucun programme BPF n'est
// détaché (résilience 3.6.5).
//
// SIGHUP (SPEC 7.1, "reload" = SIGHUP equivalent) is consumed by the same
// sigwait loop and triggers a reload of the last loaded file instead of a
// shutdown. The reload runs on the main thread but under the control
// dispatch mutex, so it can never interleave with a CLI-driven deployment.

#include "common/files.hpp"
#include "daemon/bpf_verify.hpp"
#include "daemon/control.hpp"
#include "daemon/dns_resolver.hpp"
#include "daemon/logging.hpp"
#include "daemon/privileges.hpp"
#include "daemon/slowpath.hpp"
#include "daemon/spawner.hpp"
#include "daemon/sysctl_audit.hpp"

#include <argparse/argparse.hpp>

#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#include <algorithm>
#include <atomic>
#include <bit>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <print>
#include <span>
#include <thread>
#include <vector>

namespace {

// M4.1 : sert un client `monitor` — en-tête de réponse standard (exit 0)
// puis un stream d'événements de log (une trame = une ligne JSON) jusqu'à
// fermeture : max_events atteint, client parti, ou arrêt du démon.
void serve_monitor(fw::Fd conn, const fw::daemon::Request& req, fw::daemon::SlowPath& sp,
                   const std::atomic<bool>& stop) {
    auto q = sp.subscribe_logs();
    const auto header = fw::daemon::encode_response(0, "", "");
    if (auto s = fw::daemon::send_frame(conn.get(), header); !s)
        return;
    std::uint64_t sent = 0;
    auto last = std::chrono::steady_clock::now();
    while (!stop) {
        const auto idle = req.idle_s ? std::chrono::seconds(*req.idle_s) : std::chrono::seconds(0);
        const auto wait = idle.count() > 0 ? std::min<std::chrono::milliseconds>(std::chrono::milliseconds(200), idle)
                                           : std::chrono::milliseconds(200);
        auto ev = q->pop_for(wait);
        if (!ev) {
            // délai dépassé : arrêt sur inactivité si demandé, sinon on revérifie l'arrêt
            if (idle.count() > 0 && std::chrono::steady_clock::now() - last >= idle)
                return;
            continue;
        }
        last = std::chrono::steady_clock::now();
        if (!req.filter_rule.empty() && ev->rule != req.filter_rule)
            continue;
        if (!req.filter_chain.empty() && ev->chain != req.filter_chain)
            continue;
        // SPEC 7.3: `--ruleset` filters on the originating ruleset of the
        // event (resolved from the active snapshot, 3.4 traceability).
        if (!req.filter_ruleset.empty() && ev->ruleset != req.filter_ruleset)
            continue;
        const auto line = fw::daemon::log_event_json(*ev);
        // Vue d'octets dont la taille vient de la chaîne (aucun couple pointeur/taille).
        const auto bytes = std::bit_cast<std::span<const std::uint8_t>>(std::as_bytes(std::span{line}));
        if (auto s = fw::daemon::send_frame(conn.get(), bytes); !s)
            return; // client parti
        if (req.max_events && ++sent >= *req.max_events)
            return; // le démon ferme la connexion : fin normale du stream
    }
}

} // namespace

int main(int argc, char* argv[]) {
    argparse::ArgumentParser prog("lfwalld");
    prog.add_description("Démon lfwall : service privilégié sur socket Unix + slow path d'inspection.");
    prog.add_argument("--state-dir").default_value(fw::daemon::default_state_dir().string());
    prog.add_argument("--pin-dir").default_value(fw::daemon::default_pin_dir().string());
    prog.add_argument("--bpf-object").default_value(fw::daemon::default_bpf_object().string());
    prog.add_argument("--bpf-sha256")
        .default_value(std::string())
        .help("empreinte SHA-256 attendue de l'objet BPF (S5) ; à défaut LFWALL_BPF_SHA256 "
              "ou SHASUMS256.txt à côté de l'objet (défaut : avertissement sans contrôle)");
    prog.add_argument("--socket").default_value(std::string("/run/lfwall.sock"));
    prog.add_argument("--group").help("groupe propriétaire du socket (ignoré s'il n'existe pas)");
    prog.add_argument("--inspect-bin")
        .default_value(fw::daemon::default_inspect_bin().string())
        .help("binaire des workers d'inspection (vide : slow path désactivé)");
    prog.add_argument("--user")
        .default_value(std::string())
        .help("utilisateur des workers d'inspection (défaut : aucun setuid)");
    prog.add_argument("--inspect-workers")
        .default_value(4u)
        .scan<'i', unsigned>()
        .help("taille du pool de workers d'inspection");
    prog.add_argument("--log-syslog")
        .default_value(std::string())
        .help("cible syslog RFC 5424 : udp:host:port ou unix:/dev/log (vide = off)");
    prog.add_argument("--log-file")
        .default_value(std::string())
        .help("fichier de logs JSONL rotatif (vide = off)");
    try {
        prog.parse_args(argc, argv);
    } catch (const std::exception& e) {
        std::println(stderr, "lfwalld : {}", e.what());
        return 2;
    }

    // M4.3 : exporteurs de logs (spdlog, SPEC 10.6) — avant tout thread.
    // Échec non bloquant : on avertit et on continue sur stderr seul.
    {
        fw::daemon::SpdlogOptions lo;
        lo.syslog_target = prog.get<std::string>("--log-syslog");
        lo.jsonl_path = prog.get<std::string>("--log-file");
        if (auto r = fw::daemon::init_spdlog_logging(lo); !r)
            std::println(stderr, "lfwalld : exporteurs de log indisponibles : {} (stderr seul)", r.error());
    }

    // S10 (CWE-1188) : auto-audit de durcissement noyau — AVERTISSEMENT
    // machine-lisible unique, jamais bloquant (noyaux confinés tolérés).
    std::println(stderr, "lfwalld : {}", fw::daemon::sysctl_audit_line(fw::daemon::read_sysctls()));

    // Objet BPF lu en mémoire tant qu'on est encore root (avant drop_caps) :
    // lisible même sous un répertoire en mode 700, et échec fermé au démarrage.
    const auto bpf_path = prog.get<std::string>("--bpf-object");
    auto elf = fw::read_file(bpf_path);
    if (!elf) {
        std::println(stderr, "lfwalld : lecture de l'objet BPF {} impossible : {}", bpf_path, elf.error());
        return 1;
    }
    // S5 (CWE-494) : vérification d'intégrité de l'objet BPF — le seul intrant
    // contenant du code noyau. Empreinte SHA-256 des octets lus calculée ici
    // (avant drop_caps), comparée à --bpf-sha256 / LFWALL_BPF_SHA256 /
    // SHASUMS256.txt ; divergence = refus fermé, absence d'attendu =
    // avertissement (flux de développement). L'empreinte est toujours
    // journalisée pour l'auditabilité.
    {
        constexpr const char* kEnvSha = "LFWALL_BPF_SHA256";
        const char* env_sha = std::getenv(kEnvSha);
        const auto integrity = fw::daemon::verify_bpf_object(
            std::bit_cast<std::span<const std::uint8_t>>(std::as_bytes(std::span{*elf})),
            bpf_path, prog.get<std::string>("--bpf-sha256"), env_sha ? env_sha : "");
        for (const auto& w : integrity.warnings)
            std::println(stderr, "lfwalld : avertissement : {}", w);
        if (integrity.error) {
            std::println(stderr, "lfwalld : {}", *integrity.error);
            return 1;
        }
        if (integrity.expected)
            std::println(stderr, "lfwalld : objet BPF « {} » : SHA-256 {} vérifié ({})", bpf_path,
                         integrity.computed, integrity.source);
        else
            std::println(stderr, "lfwalld : objet BPF « {} » : SHA-256 {}", bpf_path, integrity.computed);
    }

    fw::daemon::ServicePaths paths{prog.get<std::string>("--state-dir"), prog.get<std::string>("--pin-dir"),
                                   bpf_path};
    paths.bpf_object_elf = std::move(*elf);
    const auto sock_path = prog.get<std::string>("--socket");

    // Les signaux d'arrêt sont bloqués dès ici : les fils héritent du masque et
    // le fil principal les attend par sigwait (aucun handler, aucun EINTR).
    // SIGHUP is blocked the same way: it is only ever consumed by sigwait, so
    // no thread can be interrupted in the middle of a deployment.
    sigset_t stopset;
    sigemptyset(&stopset);
    sigaddset(&stopset, SIGTERM);
    sigaddset(&stopset, SIGINT);
    sigaddset(&stopset, SIGHUP);
    ::pthread_sigmask(SIG_BLOCK, &stopset, nullptr);
    ::signal(SIGPIPE, SIG_IGN);

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof addr.sun_path) {
        std::println(stderr, "lfwalld : chemin de socket trop long : {}", sock_path);
        return 1;
    }
    // Copie bornée par la vérification ci-dessus, terminaison incluse.
    std::span<char> sun_path{addr.sun_path};
    std::ranges::copy(sock_path, sun_path.begin());
    sun_path[sock_path.size()] = '\0';

    // O24: acquire an exclusive non-blocking PID lock BEFORE unlinking the
    // control socket so a second lfwalld instance fails closed instead of
    // stealing an active daemon's Unix socket.
    {
        std::error_code mk_ec;
        std::filesystem::create_directories(paths.state_dir, mk_ec);
    }
    const auto lock_path = paths.state_dir / "lfwalld.pid.lock";
    const fw::Fd pid_lock(::open(lock_path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600));
    if (!pid_lock) {
        std::println(stderr, "lfwalld : ouverture du verrou {} : {}", lock_path.string(), std::strerror(errno));
        return 1;
    }
    if (::flock(pid_lock.get(), LOCK_EX | LOCK_NB) != 0) {
        if (errno == EWOULDBLOCK || errno == EAGAIN)
            std::println(stderr, "lfwalld : une autre instance tourne déjà (verrou {})", lock_path.string());
        else
            std::println(stderr, "lfwalld : verrou {} : {}", lock_path.string(), std::strerror(errno));
        return 1;
    }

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

    // Spawner : forké AVANT l'abandon des capacités (il garde SETUID/SETGID,
    // 8.1) et vivant tant que le slow path existe. Échec fermé : sans lui,
    // aucune inspection ne pourrait jamais tourner.
    const auto inspect_bin = prog.get<std::string>("--inspect-bin");
    const auto inspect_user = prog.get<std::string>("--user");
    std::unique_ptr<fw::daemon::Spawner> spawner;
    if (!inspect_bin.empty() && std::filesystem::exists(inspect_bin)) {
        // H1: never launch inspection workers as uid 0 (which would retain
        // CAP_SETUID/SETGID/KILL across exec). Require an explicit unprivileged
        // --user whenever running as root.
        if (::geteuid() == 0 && inspect_user.empty()) {
            std::println(stderr, "lfwalld : --user requis en tant que root avec l'inspection activée "
                                 "(refus d'exécuter les workers en uid 0)");
            ::unlink(sock_path.c_str());
            return 1;
        }
        auto s = fw::daemon::Spawner::start(inspect_bin, inspect_user);
        if (!s) {
            std::println(stderr, "lfwalld : spawner : {}", s.error());
            ::unlink(sock_path.c_str());
            return 1;
        }
        spawner = std::make_unique<fw::daemon::Spawner>(std::move(*s));
    } else if (!inspect_bin.empty()) {
        // Binaire demandé mais absent : faute de frappe probable — échec
        // fermé. (Absence du défaut : simple avertissement.)
        if (prog.is_used("--inspect-bin")) {
            std::println(stderr, "lfwalld : binaire d'inspection absent : {}", inspect_bin);
            ::unlink(sock_path.c_str());
            return 1;
        }
        std::println(stderr, "lfwalld : binaire d'inspection absent : {} (slow path désactivé)", inspect_bin);
    }

    // Les cartes BPF sont comptées dans RLIMIT_MEMLOCK : illimité tant que le
    // démon est encore root plein pouvoir ; après drop_caps, CAP_SYS_RESOURCE
    // manque et le relèvement échouerait.
    struct rlimit rl{};
    if (::getrlimit(RLIMIT_MEMLOCK, &rl) == 0) {
        rl.rlim_cur = RLIM_INFINITY;
        rl.rlim_max = RLIM_INFINITY;
        if (::setrlimit(RLIMIT_MEMLOCK, &rl) != 0)
            std::println(stderr, "lfwalld : relèvement de RLIMIT_MEMLOCK impossible : {}", std::strerror(errno));
        else
            // S10 (audit PART 3) : l'illimité est requis par les cartes BPF,
            // mais rend ~35 Mo de mémoire noyau (lfw_flows/lfw_conns,
            // 262 144 × ~120 o + 65 536 × ~50 o) remplissables par le trafic.
            // Un simple avertissement : les opérateurs sous noyau confiné
            // (cgroup MemoryMax) ont déjà la protection.
            std::println(stderr,
                         "lfwalld : avertissement : RLIMIT_MEMLOCK=∞ — les cartes lfw_flows/lfw_conns "
                         "(~35 Mo remplissables par le trafic, audit PART 3) ne sont pas plafonnées ; "
                         "limite recommandée : MemoryMax sur l'unité systemd du démon");
    }

    // Socket lié et state prêt : on abandonne tout sauf CAP_BPF/NET_ADMIN/
    // PERFMON (spec 8.1). Échec fermé : un démon trop privilégié ne sert pas.
    if (auto d = fw::daemon::drop_caps(); !d) {
        std::println(stderr, "lfwalld : abandon des capacités impossible : {}", d.error());
        ::unlink(sock_path.c_str());
        return 1;
    }

    // M7.3 (SPEC 10.3): restore any persisted dynamic set entries into pinned
    // BPF maps if an active revision is already loaded across daemon restart.
    {
        fw::daemon::Service boot_svc(paths);
        boot_svc.restore_dyn_sets_on_boot();
    }

    fw::daemon::SlowPathOptions so;
    so.state_dir = paths.state_dir;
    so.pin_dir = paths.pin_dir;
    so.inspect_bin = prog.get<std::string>("--inspect-bin");
    so.user = prog.get<std::string>("--user");
    if (const unsigned n = prog.get<unsigned>("--inspect-workers"); n > 0 && n <= 64)
        so.max_workers = n;
    fw::daemon::SlowPath slowpath(std::move(so), std::move(spawner));
    slowpath.start();

    // M7.4 (SPEC 10.3): background DNS TTL/2 refresher for domain sets.
    fw::daemon::DnsRefresher dns_refresher(paths.state_dir, paths.pin_dir);
    dns_refresher.start();

    // Boucle de contrôle sur son propre fil ; Service derrière un mutex (les
    // commandes mutantes ne doivent jamais se croiser entre elles).
    std::atomic stop_ctrl = false;
    std::mutex dispatch_mu;
    // M4.1 : sessions monitor (une par client, fil dédié pour ne pas bloquer
    // la boucle de contrôle) ; `done` permet de récolter les fils terminés.
    std::mutex mon_mu;
    std::vector<std::pair<std::thread, std::shared_ptr<std::atomic<bool>>>> monitors;
    int control_rc = 0;
    std::thread control([&] {
        while (!stop_ctrl) {
            pollfd p{.fd = lfd.get(), .events = POLLIN, .revents = 0};
            const int pr = ::poll(&p, 1, 200);
            if (pr <= 0) {
                if (pr < 0 && errno != EINTR) {
                    std::println(stderr, "lfwalld : poll : {}", std::strerror(errno));
                    control_rc = 1;
                    return;
                }
                continue; // délai dépassé ou interruption : on revérifie l'arrêt
            }
            fw::Fd conn(::accept4(lfd.get(), nullptr, nullptr, SOCK_CLOEXEC));
            if (!conn) {
                if (errno != ECONNABORTED && errno != EINVAL)
                    std::println(stderr, "lfwalld : accept : {}", std::strerror(errno));
                continue;
            }
            // Un client muet ne doit pas bloquer le démon (les autres clients
            // sont servis entre deux requêtes).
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
            if (req->cmd == fw::daemon::Cmd::Monitor) {
                // Stream d'événements : fil dédié (ne bloque pas les autres clients).
                std::lock_guard lk(mon_mu);
                std::erase_if(monitors, [](auto& m) {
                    if (!m.second->load())
                        return false;
                    m.first.join();
                    return true;
                });
                auto done = std::make_shared<std::atomic<bool>>(false);
                monitors.emplace_back(
                    std::thread([c = std::move(conn), r = *req, done, &slowpath, &stop_ctrl]() mutable {
                        serve_monitor(std::move(c), r, slowpath, stop_ctrl);
                        done->store(true);
                    }),
                    std::move(done));
                continue;
            }
            fw::daemon::Output o;
            int rc;
            {
                std::lock_guard lk(dispatch_mu);
                fw::daemon::Service svc(paths);
                try {
                    rc = fw::daemon::dispatch(*req, svc, o);
                } catch (const std::exception& e) {
                    o.err += std::format("lfwall : erreur interne : {}\n", e.what());
                    rc = 1;
                }
            }
            if (auto s = fw::daemon::send_frame(conn.get(), fw::daemon::encode_response(rc, o.out, o.err)); !s)
                std::println(stderr, "lfwalld : réponse non envoyée : {}", s.error());
        }
    });

    // SIGHUP (SPEC 7.1) : reload of the last loaded file, exactly the
    // `Cmd::Reload` path of the control dispatch. It is executed here, on the
    // main thread, but behind the very same `dispatch_mu` the control thread
    // holds while serving a mutating command: a signal-driven reload therefore
    // never crosses a CLI-driven deployment (two deployments must never
    // interleave). The mutex is the only shared state touched, so no extra
    // synchronisation is needed and the control loop keeps running.
    const auto reload_on_sighup = [&] {
        fw::daemon::Output o;
        int rc = 1;
        {
            std::lock_guard lk(dispatch_mu);
            fw::daemon::Service svc(paths);
            try {
                rc = fw::daemon::dispatch(fw::daemon::Request{.cmd = fw::daemon::Cmd::Reload}, svc, o);
            } catch (const std::exception& e) {
                o.err += std::format("lfwall : erreur interne : {}\n", e.what());
                rc = 1;
            }
        }
        if (rc == 0) {
            std::println(stderr, "lfwalld : SIGHUP : rechargement effectué");
            return;
        }
        // Échec non fatal : le démon reste en service sur la configuration
        // précédente (aucun programme BPF n'est détaché, 3.6.5).
        std::print(stderr, "lfwalld : SIGHUP : rechargement échoué : {}", o.err);
        if (o.err.empty() || o.err.back() != '\n')
            std::print(stderr, "\n");
    };

    // Fil principal : SIGTERM/SIGINT (bloqués partout) reçus par sigwait ;
    // SIGHUP déclenche un rechargement et la boucle continue.
    int sig = 0;
    for (;;) {
        if (::sigwait(&stopset, &sig) != 0)
            continue; // échec de sigwait : on réessaie (jamais d'arrêt silencieux)
        if (sig != SIGHUP)
            break;
        reload_on_sighup();
    }
    stop_ctrl = true;
    control.join();
    {
        std::lock_guard lk(mon_mu);
        for (auto& m : monitors)
            m.first.join();
    }
    dns_refresher.stop();
    slowpath.stop(); // tue les workers, puis le spawner
    ::unlink(sock_path.c_str());
    return control_rc;
}
