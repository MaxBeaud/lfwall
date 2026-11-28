#include "daemon/worker_proto.hpp"

#include <poll.h>
#include <sys/socket.h>

#include <array>
#include <cerrno>
#include <cstring>
#include <format>

namespace fw::daemon {

namespace {

class Writer {
public:
    explicit Writer(MsgType t) {
        buf_.resize(header_size);
        buf_[4] = static_cast<std::uint8_t>(t);
    }
    void u8(std::uint8_t v) { buf_.push_back(v); }
    template <class T>
    void le(T v) {
        for (std::size_t i = 0; i < sizeof(T); ++i)
            buf_.push_back(static_cast<std::uint8_t>(static_cast<std::uint64_t>(v) >> (8 * i)));
    }
    void bytes(std::span<const std::uint8_t> b) { buf_.insert(buf_.end(), b.begin(), b.end()); }
    // Surcharge texte : évite la construction de span à deux paramètres
    // (taille déduite de la chaîne, jamais d'un couple pointeur/taille).
    void bytes(std::string_view s) { buf_.insert(buf_.end(), s.begin(), s.end()); }
    void str16(std::string_view s, std::string& err) {
        if (s.size() > 0xFFFF) {
            err = "champ texte trop long";
            return;
        }
        le<std::uint16_t>(static_cast<std::uint16_t>(s.size()));
        bytes(s);
    }
    std::expected<std::vector<std::uint8_t>, std::string> finish(MsgType t, std::string err = {}) {
        if (!err.empty())
            return std::unexpected(std::move(err));
        if (buf_.size() > max_size_of(t))
            return std::unexpected(std::format("message trop gros ({} o > {} o)", buf_.size(), max_size_of(t)));
        const auto n = static_cast<std::uint32_t>(buf_.size());
        for (std::size_t i = 0; i < 4; ++i)
            buf_[i] = static_cast<std::uint8_t>(n >> (8 * i));
        return std::move(buf_);
    }

private:
    std::vector<std::uint8_t> buf_;
};

class Cursor {
public:
    explicit Cursor(std::span<const std::uint8_t> b) : b_(b) {}
    template <class T>
    bool le(T& out) {
        if (b_.size() - off_ < sizeof(T))
            return false;
        std::uint64_t v = 0;
        for (std::size_t i = 0; i < sizeof(T); ++i)
            v |= static_cast<std::uint64_t>(b_[off_ + i]) << (8 * i);
        off_ += sizeof(T);
        out = static_cast<T>(v);
        return true;
    }
    bool bytes(std::size_t n, std::span<const std::uint8_t>& out) {
        if (b_.size() - off_ < n)
            return false;
        out = b_.subspan(off_, n);
        off_ += n;
        return true;
    }
    bool str16(std::string& out) {
        std::uint16_t n;
        std::span<const std::uint8_t> s;
        if (!le(n) || !bytes(n, s))
            return false;
        out.assign(reinterpret_cast<const char*>(s.data()), s.size());
        return true;
    }
    [[nodiscard]] bool done() const { return off_ == b_.size(); }

private:
    std::span<const std::uint8_t> b_;
    std::size_t off_ = 0;
};

constexpr auto truncated = "message tronqué ou octets en trop";

// Lecture little-endian d'un champ de 4 octets. Le span porte sa borne : pas
// d'arithmétique de pointeur, indexation sûre.
std::uint32_t le32(std::span<const std::uint8_t> b) {
    std::uint32_t v = 0;
    for (std::size_t i = 0; i < 4; ++i)
        v |= static_cast<std::uint32_t>(b[i]) << (8 * i);
    return v;
}

} // namespace

std::size_t max_size_of(MsgType t) noexcept {
    switch (t) {
    case MsgType::Init: return max_init_size;
    case MsgType::Ready:
    case MsgType::Event:
    case MsgType::Verdict:
    case MsgType::Log:
    case MsgType::SetOp:
    case MsgType::SetOpAck: return max_other_size;
    }
    return 0;
}std::expected<std::vector<std::uint8_t>, std::string> encode(const InitMsg& m) {
    if (m.bytecode.size() > max_init_size)
        return std::unexpected("bytecode trop gros");
    Writer w(MsgType::Init);
    w.le(m.budget_ms);
    w.le(m.mem_limit);
    w.le(static_cast<std::uint32_t>(m.bytecode.size()));
    w.bytes(std::string_view{m.bytecode});
    return w.finish(MsgType::Init);
}

std::expected<std::vector<std::uint8_t>, std::string> encode(const ReadyMsg& m) {
    Writer w(MsgType::Ready);
    std::string err;
    w.u8(m.ok ? 1 : 0);
    w.str16(m.err, err);
    return w.finish(MsgType::Ready, std::move(err));
}

std::expected<std::vector<std::uint8_t>, std::string> encode(const EventMsg& m) {
    Writer w(MsgType::Event);
    std::string err;
    w.le(m.req_id);
    w.u8(m.hook == ir::Hook::Ingress ? 0 : 1);
    w.le(m.ip_len);
    w.str16(m.iface, err);
    w.str16(m.rule, err);
    if (m.frame.size() > max_frame_size)
        err = "trame trop longue (> 256 o)";
    w.le(static_cast<std::uint16_t>(m.frame.size()));
    w.bytes(m.frame);
    return w.finish(MsgType::Event, std::move(err));
}

std::expected<std::vector<std::uint8_t>, std::string> encode(const VerdictMsg& m) {
    Writer w(MsgType::Verdict);
    std::string err;
    w.le(m.req_id);
    w.u8(static_cast<std::uint8_t>(m.result));
    w.str16(m.err, err);
    return w.finish(MsgType::Verdict, std::move(err));
}

std::expected<InitMsg, std::string> decode_init(std::span<const std::uint8_t> body) {
    Cursor c(body);
    InitMsg m;
    std::uint32_t n;
    std::span<const std::uint8_t> bc;
    if (!c.le(m.budget_ms) || !c.le(m.mem_limit) || !c.le(n) || !c.bytes(n, bc) || !c.done())
        return std::unexpected(truncated);
    m.bytecode.assign(reinterpret_cast<const char*>(bc.data()), bc.size());
    return m;
}

std::expected<ReadyMsg, std::string> decode_ready(std::span<const std::uint8_t> body) {
    Cursor c(body);
    ReadyMsg m;
    std::uint8_t ok;
    if (!c.le(ok) || ok > 1 || !c.str16(m.err) || !c.done())
        return std::unexpected(truncated);
    m.ok = ok == 1;
    return m;
}

std::expected<EventMsg, std::string> decode_event(std::span<const std::uint8_t> body) {
    Cursor c(body);
    EventMsg m;
    std::uint8_t hook;
    std::uint16_t flen;
    std::span<const std::uint8_t> frame;
    if (!c.le(m.req_id) || !c.le(hook) || !c.le(m.ip_len) || !c.str16(m.iface) || !c.str16(m.rule) ||
        !c.le(flen) || !c.bytes(flen, frame) || !c.done())
        return std::unexpected(truncated);
    if (hook > 1)
        return std::unexpected(std::format("hook inconnu : {}", hook));
    if (flen > max_frame_size)
        return std::unexpected("trame trop longue (> 256 o)");
    m.hook = hook == 0 ? ir::Hook::Ingress : ir::Hook::Egress;
    m.frame.assign(frame.begin(), frame.end());
    return m;
}

std::expected<VerdictMsg, std::string> decode_verdict(std::span<const std::uint8_t> body) {
    Cursor c(body);
    VerdictMsg m;
    std::uint8_t r;
    if (!c.le(m.req_id) || !c.le(r) || !c.str16(m.err) || !c.done())
        return std::unexpected(truncated);
    if (r > 3)
        return std::unexpected(std::format("résultat inconnu : {}", r));
    m.result = static_cast<VerdictResult>(r);
    return m;
}

std::expected<std::vector<std::uint8_t>, std::string> encode(const LogMsg& m) {
    Writer w(MsgType::Log);
    std::string err;
    w.u8(m.level > 3 ? 1 : m.level);
    w.str16(m.msg, err);
    w.str16(m.fields, err);
    return w.finish(MsgType::Log, std::move(err));
}

std::expected<LogMsg, std::string> decode_log(std::span<const std::uint8_t> body) {
    Cursor c(body);
    LogMsg m;
    if (!c.le(m.level) || !c.str16(m.msg) || !c.str16(m.fields) || !c.done())
        return std::unexpected(truncated);
    return m;
}

std::expected<std::vector<std::uint8_t>, std::string> encode(const SetOpMsg& m) {
    Writer w(MsgType::SetOp);
    std::string err;
    w.le(m.req_id);
    w.u8(m.action > 3 ? 0 : m.action);
    w.str16(m.set, err);
    w.str16(m.elem, err);
    w.le(m.timeout_s);
    return w.finish(MsgType::SetOp, std::move(err));
}

std::expected<SetOpMsg, std::string> decode_setop(std::span<const std::uint8_t> body) {
    Cursor c(body);
    SetOpMsg m;
    if (!c.le(m.req_id) || !c.le(m.action) || !c.str16(m.set) || !c.str16(m.elem) || !c.le(m.timeout_s) || !c.done())
        return std::unexpected(truncated);
    if (m.action < 1 || m.action > 3)
        return std::unexpected(std::format("action set-op inconnue : {}", m.action));
    // M12: cap worker-supplied TTL at 10 years (matching CLI parse_duration).
    constexpr std::uint64_t max_ttl_s = 10ull * 365 * 86400;
    if (m.timeout_s > max_ttl_s)
        return std::unexpected(std::format("timeout set-op hors bornes : {}s (max {}s)", m.timeout_s, max_ttl_s));
    return m;
}

std::expected<std::vector<std::uint8_t>, std::string> encode(const SetOpAck& m) {
    Writer w(MsgType::SetOpAck);
    std::string err;
    w.le(m.req_id);
    w.u8(m.ok ? 1 : 0);
    w.str16(m.err, err);
    return w.finish(MsgType::SetOpAck, std::move(err));
}

std::expected<SetOpAck, std::string> decode_setop_ack(std::span<const std::uint8_t> body) {
    Cursor c(body);
    SetOpAck m;
    std::uint8_t ok;
    if (!c.le(m.req_id) || !c.le(ok) || !c.str16(m.err) || !c.done())
        return std::unexpected(truncated);
    m.ok = ok != 0;
    return m;
}

VerdictMsg to_verdict_msg(std::uint64_t req_id, const luau::Verdict& v) {
    VerdictMsg m{.req_id = req_id, .err = v.error};
    m.result = !v.drop ? VerdictResult::NoOpinion
              : v.reject ? VerdictResult::Reject
              : *v.drop ? VerdictResult::Drop : VerdictResult::Allow;
    // L'erreur doit tenir dans un message de 8 KiB.
    if (m.err.size() > 4096)
        m.err.resize(4096);
    return m;
}

std::expected<void, std::string> send_msg(int fd, std::span<const std::uint8_t> msg) {
    for (;;) {
        const auto n = ::send(fd, msg.data(), msg.size(), MSG_NOSIGNAL);
        if (n == static_cast<ssize_t>(msg.size()))
            return {};
        if (n < 0 && errno == EINTR)
            continue;
        return std::unexpected(n < 0 ? std::format("send : {}", std::strerror(errno)) : std::string("envoi partiel"));
    }
}

std::expected<RawMsg, RecvError> recv_msg(int fd, std::chrono::milliseconds timeout) {
    auto io_err = [](std::string m) { return std::unexpected(RecvError{RecvStatus::IoError, std::move(m)}); };

    if (timeout.count() >= 0) {
        pollfd p{.fd = fd, .events = POLLIN, .revents = 0};
        for (;;) {
            const int r = ::poll(&p, 1, static_cast<int>(timeout.count()));
            if (r > 0)
                break;
            if (r == 0)
                return std::unexpected(RecvError{RecvStatus::Timeout, "délai dépassé"});
            if (errno != EINTR)
                return io_err(std::format("poll : {}", std::strerror(errno)));
        }
    }

    // 1. En-tête seul, sans consommer le message. MSG_TRUNC renvoie la taille
    // réelle du paquet SEQPACKET, même si le tampon est plus petit.
    std::array<std::uint8_t, header_size> hdr{};
    ssize_t n;
    do {
        n = ::recv(fd, hdr.data(), hdr.size(), MSG_PEEK | MSG_TRUNC);
    } while (n < 0 && errno == EINTR);
    // ECONNRESET : le pair est sorti en laissant un message non lu (ex. rejet d'un message invalide).
    if (n < 0 && errno == ECONNRESET)
        return std::unexpected(RecvError{RecvStatus::Eof, "pair disparu"});
    if (n < 0)
        return io_err(std::format("recv : {}", std::strerror(errno)));
    if (n == 0)
        return std::unexpected(RecvError{RecvStatus::Eof, "pair fermé"});
    if (n < static_cast<ssize_t>(header_size))
        return std::unexpected(RecvError{RecvStatus::Malformed, "en-tête incomplet"});

    // Le span porte sa borne : l'indexation ci-dessous est sûre.
    const std::span<const std::uint8_t> h{hdr};
    const std::uint32_t len = le32(h);
    const auto type = static_cast<MsgType>(h[4]);
    const auto max = max_size_of(type);
    if (max == 0)
        return std::unexpected(RecvError{RecvStatus::Malformed, std::format("type de message inconnu : {}", h[4])});
    if (len < header_size || len > max)
        return std::unexpected(RecvError{RecvStatus::Malformed, std::format("longueur invalide : {}", len)});
    if (static_cast<std::size_t>(n) != len)
        return std::unexpected(RecvError{RecvStatus::Malformed, "longueur annoncée ≠ taille du paquet"});

    // 2. Lecture du message entier (taille validée avant allocation).
    std::vector<std::uint8_t> buf(len);
    do {
        n = ::recv(fd, buf.data(), buf.size(), 0);
    } while (n < 0 && errno == EINTR);
    if (n < 0)
        return io_err(std::format("recv : {}", std::strerror(errno)));
    if (static_cast<std::size_t>(n) != len)
        return std::unexpected(RecvError{RecvStatus::Malformed, "lecture partielle"});
    buf.erase(buf.begin(), buf.begin() + header_size);
    return RawMsg{type, std::move(buf)};
}

} // namespace fw::daemon
