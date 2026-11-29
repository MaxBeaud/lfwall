#include "daemon/control.hpp"

#include "common/fd.hpp"

#include <sys/socket.h>
#include <sys/un.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <format>
#include <span>
#include <variant>

namespace fw::daemon {

namespace {

constexpr struct { Cmd c; const char* n; } cmd_names[] = {
    {Cmd::Load, "load"},     {Cmd::Reload, "reload"}, {Cmd::Rollback, "rollback"}, {Cmd::Unload, "unload"},
    {Cmd::Status, "status"}, {Cmd::Set, "set"},       {Cmd::Ruleset, "ruleset"},   {Cmd::Routeset, "routeset"},
    {Cmd::Stats, "stats"},   {Cmd::Monitor, "monitor"}, {Cmd::Flows, "flows"},
    {Cmd::Promote, "promote"}, {Cmd::Abort, "abort"},
};

void put_u32(std::vector<std::uint8_t>& b, std::uint32_t v) {
    for (int i = 0; i < 4; ++i)
        b.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}
void put_str(std::vector<std::uint8_t>& b, const std::string& s) {
    put_u32(b, static_cast<std::uint32_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}
bool get_u32(std::span<const std::uint8_t> b, std::size_t& off, std::uint32_t& v) {
    if (b.size() - off < 4)
        return false;
    v = 0;
    for (int i = 0; i < 4; ++i)
        v |= static_cast<std::uint32_t>(b[off + i]) << (8 * i);
    off += 4;
    return true;
}
bool get_str(std::span<const std::uint8_t> b, std::size_t& off, std::string& s) {
    std::uint32_t n;
    if (!get_u32(b, off, n) || b.size() - off < n)
        return false;
    // Sous-vue bornée : la taille vient du champ validé ci-dessus.
    const auto bytes = b.subspan(off, n);
    s.assign(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    off += n;
    return true;
}

std::expected<void, std::string> write_all(int fd, std::span<const std::uint8_t> data) {
    // La vue restante porte sa borne : pas d'arithmétique de pointeur.
    while (!data.empty()) {
        const auto w = ::send(fd, data.data(), data.size(), MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return std::unexpected(std::format("send : {}", std::strerror(errno)));
        data = data.subspan(static_cast<std::size_t>(w));
    }
    return {};
}

std::expected<void, std::string> read_all(int fd, std::span<std::uint8_t> data) {
    while (!data.empty()) {
        const auto r = ::recv(fd, data.data(), data.size(), 0);
        if (r < 0 && errno == EINTR)
            continue;
        if (r == 0)
            return std::unexpected("connexion fermée par le pair");
        if (r < 0)
            return std::unexpected(std::format("recv : {}", std::strerror(errno)));
        data = data.subspan(static_cast<std::size_t>(r));
    }
    return {};
}

} // namespace

std::vector<std::uint8_t> encode_request(const Request& r) {
    using namespace json;
    const char* name = "status";
    for (const auto& [c, n] : cmd_names)
        if (c == r.cmd)
            name = n;
    Object o{{"cmd", name}};
    switch (r.cmd) {
    case Cmd::Load: {
        o.emplace_back("load_request", request_json(r.load));
        o.emplace_back("dry_run", r.dry_run);
        o.emplace_back("json", r.json);
        Array only;
        for (const auto& iface : r.only_ifaces)
            only.emplace_back(iface);
        o.emplace_back("only_ifaces", std::move(only));
        break;
    }
    case Cmd::Rollback:
        o.emplace_back("revision", r.revision ? Value(*r.revision) : Value(nullptr));
        break;
    case Cmd::Unload: o.emplace_back("force", r.force); break;
    case Cmd::Status: o.emplace_back("json", r.json); break;
    case Cmd::Set:
        o.emplace_back("action", r.action);
        o.emplace_back("name", r.name);
        o.emplace_back("element", r.element);
        o.emplace_back("timeout", r.timeout ? Value(*r.timeout) : Value(nullptr));
        break;
    case Cmd::Ruleset:
    case Cmd::Routeset:
        o.emplace_back("action", r.action);
        o.emplace_back("name", r.name.empty() ? Value(nullptr) : Value(r.name));
        o.emplace_back("json", r.json);
        break;
    case Cmd::Stats:
        o.emplace_back("json", r.json);
        o.emplace_back("prom", r.prom);
        break;
    case Cmd::Flows:
        o.emplace_back("json", r.json);
        o.emplace_back("nat_only", r.nat_only);
        o.emplace_back("filter_proto", r.filter_proto.empty() ? Value(nullptr) : Value(r.filter_proto));
        break;
    case Cmd::Monitor:
        o.emplace_back("json", r.json);
        o.emplace_back("max_events", r.max_events ? Value(*r.max_events) : Value(nullptr));
        o.emplace_back("idle_s", r.idle_s ? Value(*r.idle_s) : Value(nullptr));
        o.emplace_back("filter_rule", r.filter_rule.empty() ? Value(nullptr) : Value(r.filter_rule));
        o.emplace_back("filter_chain", r.filter_chain.empty() ? Value(nullptr) : Value(r.filter_chain));
        o.emplace_back("filter_ruleset", r.filter_ruleset.empty() ? Value(nullptr) : Value(r.filter_ruleset));
        break;
    case Cmd::Reload:
    case Cmd::Promote:
    case Cmd::Abort: break;
    }
    const auto s = Value(std::move(o)).dump();
    return {s.begin(), s.end()};
}

std::expected<Request, std::string> decode_request(std::span<const std::uint8_t> b) {
    auto v = json::parse({reinterpret_cast<const char*>(b.data()), b.size()});
    if (!v)
        return std::unexpected("requête JSON invalide : " + v.error());
    if (!v->is_object())
        return std::unexpected("requête : objet JSON attendu");
    try {
        Request r;
        const auto& cmd = (*v)["cmd"].as_string();
        bool found = false;
        for (const auto& [c, n] : cmd_names)
            if (cmd == n) {
                r.cmd = c;
                found = true;
            }
        if (!found)
            return std::unexpected(std::format("commande inconnue : {}", cmd));
        const auto flag = [&](const char* k) {
            const auto* x = v->find(k);
            return x && !x->is_null() && x->as_bool();
        };
        const auto str = [&](const char* k) {
            const auto* x = v->find(k);
            return x && !x->is_null() ? x->as_string() : std::string();
        };
        const auto num = [&](const char* k) -> std::optional<std::int64_t> {
            const auto* x = v->find(k);
            if (!x || x->is_null())
                return std::nullopt;
            return x->as_int();
        };
        switch (r.cmd) {
        case Cmd::Load:
            r.load = request_from((*v)["load_request"]);
            r.dry_run = flag("dry_run");
            r.json = flag("json");
            if (const auto* only = v->find("only_ifaces"); only && !only->is_null()) {
                if (!only->is_array())
                    return std::unexpected("only_ifaces : tableau JSON attendu");
                for (const auto& item : only->as_array())
                    r.only_ifaces.push_back(item.as_string());
            }
            break;
        case Cmd::Rollback:
            if (const auto n = num("revision")) {
                if (*n < 0 || *n > UINT32_MAX)
                    return std::unexpected("révision hors limites");
                r.revision = static_cast<std::uint32_t>(*n);
            }
            break;
        case Cmd::Unload: r.force = flag("force"); break;
        case Cmd::Status: r.json = flag("json"); break;
        case Cmd::Set:
            r.action = str("action");
            r.name = str("name");
            r.element = str("element");
            if (const auto n = num("timeout")) {
                // Borne : au-delà, le cast vers seconds::rep (int64) bouclerait
                // négatif et l'expiration serait dans le passé.
                constexpr std::int64_t max_timeout_s = 10LL * 365 * 24 * 3600; // 10 ans
                if (*n < 0 || *n > max_timeout_s)
                    return std::unexpected("délai hors limites (0..10 ans)");
                r.timeout = static_cast<std::uint64_t>(*n);
            }
            break;
        case Cmd::Ruleset:
        case Cmd::Routeset:
            r.action = str("action");
            r.name = str("name");
            r.json = flag("json");
            break;
        case Cmd::Stats:
            r.json = flag("json");
            r.prom = flag("prom");
            break;
        case Cmd::Flows:
            r.json = flag("json");
            r.nat_only = flag("nat_only");
            r.filter_proto = str("filter_proto");
            break;
        case Cmd::Monitor: {
            r.json = flag("json");
            if (const auto n = num("max_events")) {
                if (*n <= 0)
                    return std::unexpected("max_events doit être > 0");
                r.max_events = static_cast<std::uint64_t>(*n);
            }
            if (const auto n = num("idle_s")) {
                if (*n <= 0)
                    return std::unexpected("idle_s doit être > 0");
                r.idle_s = static_cast<std::uint64_t>(*n);
            }
            if (const auto* x = v->find("filter_rule"); x && !x->is_null())
                r.filter_rule = x->as_string();
            if (const auto* x = v->find("filter_chain"); x && !x->is_null())
                r.filter_chain = x->as_string();
            if (const auto* x = v->find("filter_ruleset"); x && !x->is_null())
                r.filter_ruleset = x->as_string();
            break;
        }
        case Cmd::Reload:
        case Cmd::Promote:
        case Cmd::Abort: break;
        }
        return r;
    } catch (const std::exception& e) {
        return std::unexpected(std::format("requête mal formée : {}", e.what()));
    }
}

std::vector<std::uint8_t> encode_response(int exit, const std::string& out, const std::string& err) {
    std::vector<std::uint8_t> b;
    b.reserve(12 + out.size() + err.size());
    put_u32(b, static_cast<std::uint32_t>(exit));
    put_str(b, out);
    put_str(b, err);
    return b;
}

std::expected<Response, std::string> decode_response(std::span<const std::uint8_t> b) {
    Response r;
    std::size_t off = 0;
    std::uint32_t code;
    if (!get_u32(b, off, code) || !get_str(b, off, r.out) || !get_str(b, off, r.err) || off != b.size())
        return std::unexpected("réponse tronquée ou octets en trop");
    r.exit = static_cast<std::int32_t>(code);
    return r;
}

std::expected<void, std::string> send_frame(int fd, std::span<const std::uint8_t> payload) {
    if (payload.size() > max_control_frame)
        return std::unexpected(std::format("trame trop grosse ({} o > {} o)", payload.size(), max_control_frame));
    std::vector<std::uint8_t> hdr;
    put_u32(hdr, static_cast<std::uint32_t>(payload.size()));
    if (auto r = write_all(fd, hdr); !r)
        return r;
    return write_all(fd, payload);
}

// Connexion au socket Unix du démon (SOCK_STREAM|CLOEXEC).
std::expected<Fd, std::string> open_unix(const std::filesystem::path& socket) {
    const auto path = socket.string();
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (path.size() >= sizeof addr.sun_path)
        return std::unexpected(std::format("chemin de socket trop long : {}", path));
    // Copie bornée par la vérification ci-dessus, terminaison incluse.
    std::span<char> sun_path{addr.sun_path};
    std::ranges::copy(path, sun_path.begin());
    sun_path[path.size()] = '\0';
    Fd fd(::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0));
    if (!fd)
        return std::unexpected(std::format("socket : {}", std::strerror(errno)));
    if (::connect(fd.get(), reinterpret_cast<const sockaddr*>(&addr), sizeof addr) != 0)
        return std::unexpected(std::format("démon injoignable ({}) : {}", path, std::strerror(errno)));
    return fd;
}

std::expected<std::vector<std::uint8_t>, std::string> recv_frame(int fd) {
    std::array<std::uint8_t, 4> hdr{};
    if (auto r = read_all(fd, hdr); !r)
        return std::unexpected(r.error());
    std::size_t off = 0;
    std::uint32_t len;
    get_u32(hdr, off, len);
    if (len > max_control_frame)
        return std::unexpected(std::format("trame trop grosse ({} o > {} o)", len, max_control_frame));
    std::vector<std::uint8_t> buf(len);
    if (auto r = read_all(fd, buf); !r)
        return std::unexpected(r.error());
    return buf;
}

std::expected<ClientResult, std::string> send_command(const std::filesystem::path& socket, const Request& req) {
    const auto fd = open_unix(socket);
    if (!fd)
        return std::unexpected(fd.error());
    const auto bytes = encode_request(req);
    if (auto r = send_frame(fd->get(), bytes); !r)
        return std::unexpected(std::format("envoi au démon ({}) : {}", socket.string(), r.error()));
    auto frame = recv_frame(fd->get());
    if (!frame)
        return std::unexpected(std::format("réponse du démon ({}) : {}", socket.string(), frame.error()));
    auto resp = decode_response(*frame);
    if (!resp)
        return std::unexpected(std::format("réponse du démon ({}) : {}", socket.string(), resp.error()));
    return ClientResult{resp->exit, std::move(resp->out), std::move(resp->err)};
}

std::expected<ClientResult, std::string> send_monitor(const std::filesystem::path& socket, const Request& req,
                                                       const std::function<bool(const std::string&)>& on_event) {
    const auto fd = open_unix(socket);
    if (!fd)
        return std::unexpected(fd.error());
    const auto bytes = encode_request(req);
    if (auto r = send_frame(fd->get(), bytes); !r)
        return std::unexpected(std::format("envoi au démon ({}) : {}", socket.string(), r.error()));
    // En-tête de réponse habituel, puis un stream d'événements (une trame =
    // une ligne JSON) jusqu'à fermeture par le démon.
    auto head = recv_frame(fd->get());
    if (!head)
        return std::unexpected(std::format("réponse du démon ({}) : {}", socket.string(), head.error()));
    auto resp = decode_response(*head);
    if (!resp)
        return std::unexpected(std::format("réponse du démon ({}) : {}", socket.string(), resp.error()));
    if (resp->exit != 0)
        return ClientResult{resp->exit, std::move(resp->out), std::move(resp->err)};
    while (true) {
        auto ev = recv_frame(fd->get());
        if (!ev) {
            if (ev.error() == "connexion fermée par le pair")
                break; // fin normale du stream (max_events ou arrêt du démon)
            return std::unexpected(std::format("stream du démon ({}) : {}", socket.string(), ev.error()));
        }
        const std::string line(reinterpret_cast<const char*>(ev->data()), ev->size());
        if (!on_event(line))
            break; // le client demande l'arrêt : on ferme, le démon verra l'EOF
    }
    return ClientResult{resp->exit, std::move(resp->out), std::move(resp->err)};
}

int dispatch(const Request& r, Service& svc, Output& o) {
    switch (r.cmd) {
    case Cmd::Load: return svc.load(r.load, r.dry_run, r.json, o, r.only_ifaces);
    case Cmd::Reload: return svc.reload(o);
    case Cmd::Rollback: return svc.rollback(r.revision, o);
    case Cmd::Promote: return svc.promote(o);
    case Cmd::Abort: return svc.abort_canary(o);
    case Cmd::Unload: return svc.unload(r.force, o);
    case Cmd::Status: return svc.status(r.json, o);
    case Cmd::Stats: return svc.stats(r.json, o, r.prom);
    case Cmd::Flows: return svc.flows(r.json, r.nat_only, r.filter_proto, o);
    case Cmd::Monitor:
        // servi en stream par la boucle de contrôle de lfwalld (hors dispatch)
        return o.fail("monitor est servi en stream par lfwalld, pas par dispatch");
    case Cmd::Set: {
        if (r.action != "add" && r.action != "remove" && r.action != "flush")
            return o.fail(std::format("set : action inconnue : {}", r.action));
        if (r.action != "flush" && r.element.empty())
            return o.fail(std::format("set {} : élément attendu", r.action));
        if (r.timeout && r.action != "add")
            return o.fail("--timeout ne s'applique qu'à 'set add'");
        std::optional<std::chrono::seconds> t;
        if (r.timeout)
            t = std::chrono::seconds(static_cast<std::chrono::seconds::rep>(*r.timeout));
        return svc.set_command(r.action, r.name, r.element, t, o);
    }
    case Cmd::Ruleset:
    case Cmd::Routeset: {
        const bool rs = r.cmd == Cmd::Routeset;
        if (r.action == "list")
            return svc.list_modules(rs, r.json, o);
        if (r.action != "enable" && r.action != "disable")
            return o.fail(std::format("{} : action inconnue : {}", rs ? "routeset" : "ruleset", r.action));
        if (r.name.empty())
            return o.fail(std::format("{} {} : nom attendu", rs ? "routeset" : "ruleset", r.action));
        return svc.toggle_module(rs, r.name, r.action == "enable", o);
    }
    }
    return o.fail("commande inconnue");
}

} // namespace fw::daemon
