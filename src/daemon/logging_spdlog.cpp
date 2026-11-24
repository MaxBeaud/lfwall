// M4.3 (SPEC 10.6) : exporteurs de logs de lfwalld via spdlog.
//
// Ce fichier n'est compilé QUE dans lfwalld (jamais dans lfwall-inspect
// seccomp'd ni lfwall_core) : il est le seul à embarquer spdlog. Le cœur
// recoit les événements via set_log_sink() (logging.hpp).
//
// Sinks : stderr (debug), syslog RFC 5424 (custom sink UDP/Unix, best-effort),
// fichier JSONL (une ligne JSON = un événement, pattern "%v").

#include "daemon/logging.hpp"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <ctime>
#include <expected>
#include <format>
#include <string>
#include <vector>
#include <unistd.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/un.h>

#ifdef LFWALL_HAVE_SPDLOG
#include <spdlog/sinks/base_sink.h>
#include <spdlog/sinks/stdout_sinks.h>
#include <spdlog/sinks/rotating_file_sink.h>
#include <spdlog/spdlog.h>
#endif

namespace fw::daemon {

#ifdef LFWALL_HAVE_SPDLOG

namespace {

// Sink syslog RFC 5424 : « <PRI>1 <ISO8601> <host> lfwalld <pid> lfwall - <MSG> »
// où MSG est la ligne JSON de l'événement (champs structurés inclus).
// Best-effort : un échec d'envoi est compté, jamais bloquant.
class Rfc5424Sink final : public spdlog::sinks::base_sink<std::mutex> {
public:
    // "udp:host:port" ou "unix:/chemin"
    static std::expected<std::unique_ptr<Rfc5424Sink>, std::string> create(const std::string& target) {
        auto s = std::make_unique<Rfc5424Sink>();
        if (target.starts_with("unix:")) {
            s->unix_addr_ = target.substr(5);
            if (s->unix_addr_.size() >= sizeof(sockaddr_un::sun_path))
                return std::unexpected("chemin de socket trop long");
            s->fd_ = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (s->fd_ < 0)
                return std::unexpected(std::format("socket unix : {}", std::strerror(errno)));
        } else if (target.starts_with("udp:")) {
            const auto hp = target.substr(4);
            const auto colon = hp.rfind(':');
            if (colon == std::string::npos)
                return std::unexpected("cible udp mal formée (host:port attendu)");
            addrinfo hints{};
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_DGRAM;
            addrinfo* res = nullptr;
            const int rc = ::getaddrinfo(hp.substr(0, colon).c_str(), hp.substr(colon + 1).c_str(), &hints, &res);
            if (rc != 0)
                return std::unexpected(std::format("getaddrinfo : {}", ::gai_strerror(rc)));
            s->fd_ = ::socket(res->ai_family, SOCK_DGRAM | SOCK_CLOEXEC, res->ai_protocol);
            if (s->fd_ >= 0 && res->ai_addrlen <= sizeof s->addr_storage_) {
                // Borne prouvée par la condition ci-dessus (ai_addrlen ≤ taille
                // du sockaddr_storage de destination).
#pragma clang unsafe_buffer_usage begin
                std::memcpy(&s->addr_storage_, res->ai_addr, res->ai_addrlen);
#pragma clang unsafe_buffer_usage end
                s->addr_len_ = res->ai_addrlen;
            } else if (s->fd_ >= 0) {
                ::close(s->fd_);
                s->fd_ = -1;
            }
            ::freeaddrinfo(res);
            if (s->fd_ < 0)
                return std::unexpected(std::format("socket udp : {}", std::strerror(errno)));
        } else {
            return std::unexpected("cible syslog inconnue (udp:… ou unix:… attendu)");
        }
        return s;
    }

    ~Rfc5424Sink() override {
        if (fd_ >= 0)
            ::close(fd_);
    }

    static std::string host_name() {
        char buf[256] = {};
        return ::gethostname(buf, sizeof buf) == 0 ? std::string(buf) : std::string("localhost");
    }

    [[nodiscard]] std::uint64_t dropped() const { return dropped_; }

protected:
    void sink_it_(const spdlog::details::log_msg& msg) override {
        // PRI = facility(user=1) * 8 + severity (RFC 5424: debug=7, info=6,
        // warning=4, error=3, critical=2). spdlog level_enum order is:
        // trace=0, debug=1, info=2, warn=3, err=4, critical=5, off=6.
        static constexpr std::array<int, 8> sev = {7, 7, 6, 4, 3, 2, 0, 0};
        const int pri = 8 + sev.at(static_cast<std::size_t>(msg.level));
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(msg.time.time_since_epoch());
        const std::time_t t = std::chrono::system_clock::to_time_t(
            std::chrono::system_clock::time_point(ms));
        std::tm tm{};
        ::gmtime_r(&t, &tm);
        const auto frac = ms.count() % 1000;
        const std::string line = std::format("<{}>1 {:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z {} lfwalld {} lfwall - {}",
                                             pri, tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour,
                                             tm.tm_min, tm.tm_sec, frac, host_, static_cast<long>(::getpid()),
                                             std::string(msg.payload.data(), msg.payload.size()));
        send(line);
    }
    void flush_() override {}

private:
    void send(const std::string& line) {
        if (fd_ < 0)
            return;
        ssize_t rc;
        if (!unix_addr_.empty()) {
            sockaddr_un un{};
            un.sun_family = AF_UNIX;
            // Borne prouvée : la configuration refuse un chemin ≥ sizeof sun_path.
#pragma clang unsafe_buffer_usage begin
            std::memcpy(un.sun_path, unix_addr_.c_str(), unix_addr_.size() + 1);
#pragma clang unsafe_buffer_usage end
            rc = ::sendto(fd_, line.data(), line.size(), MSG_NOSIGNAL, reinterpret_cast<const sockaddr*>(&un),
                          sizeof un);
        } else {
            rc = ::sendto(fd_, line.data(), line.size(), MSG_NOSIGNAL,
                          reinterpret_cast<const sockaddr*>(&addr_storage_), addr_len_);
        }
        if (rc < 0)
            ++dropped_;
    }

    int fd_ = -1;
    std::string unix_addr_;
    sockaddr_storage addr_storage_{};
    socklen_t addr_len_ = 0;
    std::string host_ = host_name();
    std::uint64_t dropped_ = 0;
};

spdlog::level::level_enum to_spdlog(LogLevel l) {
    switch (l) {
    case LogLevel::Debug: return spdlog::level::debug;
    case LogLevel::Info: return spdlog::level::info;
    case LogLevel::Warn: return spdlog::level::warn;
    case LogLevel::Error: return spdlog::level::err;
    }
    return spdlog::level::info;
}

} // namespace

// Crée le logger « lfwalld » et branche le sink cœur. Pattern "%v" : le message
// est la ligne JSON de l'événement, telle quelle.
std::expected<void, std::string> init_spdlog_logging(const SpdlogOptions& opts) {
    std::vector<spdlog::sink_ptr> sinks;
    if (opts.stderr_sink)
        sinks.push_back(std::make_shared<spdlog::sinks::stderr_sink_mt>());
    if (!opts.syslog_target.empty()) {
        auto s = Rfc5424Sink::create(opts.syslog_target);
        if (!s)
            return std::unexpected(std::format("sink syslog : {}", s.error()));
        sinks.push_back(std::move(*s));
    }
    if (!opts.jsonl_path.empty()) {
        try {
            sinks.push_back(std::make_shared<spdlog::sinks::rotating_file_sink_mt>(opts.jsonl_path, 16 << 20, 3));
        } catch (const std::exception& e) {
            return std::unexpected(std::format("sink fichier JSONL : {}", e.what()));
        }
    }
    auto logger = std::make_shared<spdlog::logger>("lfwalld", sinks.begin(), sinks.end());
    logger->set_pattern("%v"); // le message = la ligne JSON, aucun préfixe
    logger->set_level(spdlog::level::debug);
    spdlog::register_logger(logger);
    spdlog::set_default_logger(logger);
    set_log_sink([](LogLevel l, const std::string& json_line) { spdlog::default_logger()->log(to_spdlog(l), json_line); });
    return {};
}

#else

std::expected<void, std::string> init_spdlog_logging(const SpdlogOptions&) {
    return std::unexpected("lfwalld compilé sans spdlog : exporteurs indisponibles (stderr seul)");
}

#endif

} // namespace fw::daemon
