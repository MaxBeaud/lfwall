#include "daemon/dns_resolver.hpp"

#include "common/fd.hpp"
#include "common/parse.hpp"
#include "compiler/maps.hpp"
#include "daemon/loader.hpp"
#include "daemon/state.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <bit>
#include <cctype>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <print>
#include <set>
#include <sstream>
#include <thread>

namespace fw::daemon {

namespace fs = std::filesystem;

bool is_valid_domain(std::string_view host) noexcept {
    if (!host.empty() && host.back() == '.')
        host.remove_suffix(1);
    if (host.empty() || host.size() > 253)
        return false;
    std::size_t label_len = 0;
    for (std::size_t i = 0; i < host.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(host[i]);
        if (c == '.') {
            if (label_len == 0 || label_len > 63 || host[i - 1] == '-')
                return false;
            label_len = 0;
            continue;
        }
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' ||
                        c == '_';
        if (!ok)
            return false;
        if (label_len == 0 && c == '-')
            return false;
        ++label_len;
        if (label_len > 63)
            return false;
    }
    return label_len > 0 && host.back() != '-';
}

std::string normalize_domain(std::string_view host) {
    if (!host.empty() && host.back() == '.')
        host.remove_suffix(1);
    std::string out;
    out.reserve(host.size());
    for (const char ch : host)
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    return out;
}

bool is_domain_elem(std::string_view elem) noexcept {
    if (elem.size() < 7)
        return false;
    constexpr std::string_view prefix = "domain:";
    for (std::size_t i = 0; i < prefix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(elem[i])) != prefix[i])
            return false;
    }
    return true;
}

std::optional<std::string> parse_domain_elem(std::string_view elem) {
    if (!is_domain_elem(elem))
        return std::nullopt;
    const auto host = elem.substr(7);
    if (!is_valid_domain(host))
        return std::nullopt;
    return normalize_domain(host);
}

namespace {

struct DnsEndpoint {
    net::IpAddr addr;
    std::uint16_t port = 53;
};

std::optional<DnsEndpoint> parse_endpoint(std::string_view text) {
    if (text.empty())
        return std::nullopt;
    if (text.front() == '[') {
        const auto close = text.find(']');
        if (close == std::string_view::npos)
            return std::nullopt;
        const auto ip = net::IpAddr::parse(text.substr(1, close - 1));
        if (!ip)
            return std::nullopt;
        std::uint16_t port = 53;
        if (close + 1 < text.size()) {
            if (text[close + 1] != ':')
                return std::nullopt;
            const auto p = parse_uint<std::uint16_t>(text.substr(close + 2));
            if (!p || *p == 0)
                return std::nullopt;
            port = *p;
        }
        return DnsEndpoint{.addr = *ip, .port = port};
    }
    // Check IPv4:port vs bare IPv4 / bare IPv6.
    if (const auto ip = net::IpAddr::parse(text))
        return DnsEndpoint{.addr = *ip, .port = 53};
    const auto colon = text.rfind(':');
    if (colon == std::string_view::npos)
        return std::nullopt;
    const auto ip = net::IpAddr::parse(text.substr(0, colon));
    const auto p = parse_uint<std::uint16_t>(text.substr(colon + 1));
    if (!ip || !p || *p == 0)
        return std::nullopt;
    return DnsEndpoint{.addr = *ip, .port = *p};
}

std::optional<DnsEndpoint> discover_nameserver(bool& explicit_env) {
    explicit_env = false;
    if (const char* env = std::getenv("LFWALL_DNS_SERVER"); env && *env) {
        explicit_env = true;
        return parse_endpoint(env);
    }
    std::ifstream f("/etc/resolv.conf");
    std::string line;
    while (std::getline(f, line)) {
        std::istringstream iss(line);
        std::string kw, addr;
        if (iss >> kw >> addr && kw == "nameserver") {
            if (const auto ep = parse_endpoint(addr))
                return ep;
        }
    }
    return std::nullopt;
}

std::vector<std::uint8_t> build_dns_query(std::string_view host, std::uint16_t qtype, std::uint16_t id) {
    std::vector<std::uint8_t> pkt;
    pkt.reserve(12 + host.size() + 6);
    // Header: ID, RD=1 (0x0100), QDCOUNT=1, AN/NS/AR=0.
    pkt.push_back(static_cast<std::uint8_t>(id >> 8));
    pkt.push_back(static_cast<std::uint8_t>(id & 0xFF));
    pkt.push_back(0x01);
    pkt.push_back(0x00);
    pkt.push_back(0x00);
    pkt.push_back(0x01);
    for (int i = 0; i < 6; ++i)
        pkt.push_back(0x00);

    // QNAME labels.
    std::size_t pos = 0;
    while (pos < host.size()) {
        const auto dot = host.find('.', pos);
        const auto end = dot == std::string_view::npos ? host.size() : dot;
        const auto len = end - pos;
        if (len == 0 || len > 63)
            return {};
        pkt.push_back(static_cast<std::uint8_t>(len));
        for (std::size_t i = pos; i < end; ++i)
            pkt.push_back(static_cast<std::uint8_t>(host[i]));
        pos = end + 1;
    }
    pkt.push_back(0x00);
    // QTYPE, QCLASS=IN (1).
    pkt.push_back(static_cast<std::uint8_t>(qtype >> 8));
    pkt.push_back(static_cast<std::uint8_t>(qtype & 0xFF));
    pkt.push_back(0x00);
    pkt.push_back(0x01);
    return pkt;
}

std::uint16_t read_u16(std::span<const std::uint8_t> buf, std::size_t off) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(buf[off]) << 8) | buf[off + 1]);
}

std::uint32_t read_u32(std::span<const std::uint8_t> buf, std::size_t off) noexcept {
    return (static_cast<std::uint32_t>(buf[off]) << 24) | (static_cast<std::uint32_t>(buf[off + 1]) << 16) |
           (static_cast<std::uint32_t>(buf[off + 2]) << 8) | static_cast<std::uint32_t>(buf[off + 3]);
}

// Safely decode an RFC 1035 domain name (handling compression pointers) into
// lowercase dotted text and advance `off` past the wire name.
bool decode_dns_name(std::span<const std::uint8_t> buf, std::size_t& off, std::string& out) {
    out.clear();
    std::size_t cur = off;
    std::size_t hops = 0;
    bool jumped = false;
    while (cur < buf.size()) {
        const std::uint8_t len = buf[cur];
        if (len == 0) {
            if (!jumped)
                off = cur + 1;
            return true;
        }
        if ((len & 0xC0u) == 0xC0u) {
            if (cur + 1 >= buf.size() || ++hops > 16)
                return false;
            const std::size_t ptr = (static_cast<std::size_t>(len & 0x3Fu) << 8) | buf[cur + 1];
            if (ptr >= buf.size())
                return false;
            if (!jumped) {
                off = cur + 2;
                jumped = true;
            }
            cur = ptr;
            continue;
        }
        if ((len & 0xC0u) != 0)
            return false; // reserved label type
        if (cur + 1 + len > buf.size())
            return false;
        if (!out.empty())
            out.push_back('.');
        if (out.size() + len > 255)
            return false;
        for (std::size_t i = 0; i < len; ++i)
            out.push_back(static_cast<char>(std::tolower(buf[cur + 1 + i])));
        cur += 1 + len;
    }
    return false;
}

std::optional<std::uint16_t> random_txid() noexcept {
    std::uint16_t id = 0;
    for (int tries = 0; tries < 4; ++tries) {
        const ssize_t n = ::getrandom(&id, sizeof id, 0);
        if (n == static_cast<ssize_t>(sizeof id))
            return id;
        if (n < 0 && errno != EINTR)
            return std::nullopt;
    }
    return std::nullopt;
}

bool query_udp(const DnsEndpoint& ep, std::string_view host, std::uint16_t qtype,
               std::vector<net::Cidr>& out_cidrs, std::optional<std::uint32_t>& min_ttl) {
    const auto id_opt = random_txid();
    if (!id_opt)
        return false;
    const std::uint16_t id = *id_opt;
    const auto query = build_dns_query(host, qtype, id);
    if (query.empty())
        return false;

    const int family = ep.addr.family == net::Family::V4 ? AF_INET : AF_INET6;
    const Fd sock(::socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0));
    if (!sock)
        return false;
    const timeval tv{.tv_sec = 1, .tv_usec = 500'000};
    ::setsockopt(sock.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    ::setsockopt(sock.get(), SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);

    int rc = -1;
    if (ep.addr.family == net::Family::V4) {
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_port = htons(ep.port);
        const std::array<std::uint8_t, 4> b4{ep.addr.bytes[0], ep.addr.bytes[1], ep.addr.bytes[2], ep.addr.bytes[3]};
        sin.sin_addr = std::bit_cast<in_addr>(b4);
        rc = ::connect(sock.get(), reinterpret_cast<const sockaddr*>(&sin), sizeof sin);
    } else {
        sockaddr_in6 sin6{};
        sin6.sin6_family = AF_INET6;
        sin6.sin6_port = htons(ep.port);
        sin6.sin6_addr = std::bit_cast<in6_addr>(ep.addr.bytes);
        rc = ::connect(sock.get(), reinterpret_cast<const sockaddr*>(&sin6), sizeof sin6);
    }
    if (rc != 0)
        return false;
    if (::send(sock.get(), query.data(), query.size(), 0) != static_cast<ssize_t>(query.size()))
        return false;

    // H3 + O37: verify cryptographic TXID + exact echoed question (QNAME, QTYPE, QCLASS)
    // and accept only in-bailiwick answer RRs (matching `host` or a CNAME chain).
    // Bound total wall time strictly to 1.5 s by updating SO_RCVTIMEO to remaining
    // deadline on each recv iteration; ignore truncated stray datagrams (< 12 B).
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(1500);
    std::array<std::uint8_t, 1500> resp{};
    for (int attempts = 0; attempts < 8; ++attempts) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline)
            return false;
        const auto rem_us = std::max<std::int64_t>(
            1000, std::chrono::duration_cast<std::chrono::microseconds>(deadline - now).count());
        const timeval rtv{.tv_sec = static_cast<time_t>(rem_us / 1'000'000),
                          .tv_usec = static_cast<suseconds_t>(rem_us % 1'000'000)};
        ::setsockopt(sock.get(), SOL_SOCKET, SO_RCVTIMEO, &rtv, sizeof rtv);
        const ssize_t n = ::recv(sock.get(), resp.data(), resp.size(), 0);
        if (n < 0)
            return false;
        if (n < 12)
            continue;
        const auto buf = std::span<const std::uint8_t>{resp}.first(static_cast<std::size_t>(n));
        if (read_u16(buf, 0) != id)
            continue; // stray or spoofed TXID: ignore and keep waiting
        const std::uint16_t flags = read_u16(buf, 2);
        if ((flags & 0x8000u) == 0)
            continue; // not a response
        const std::uint16_t qdcount = read_u16(buf, 4);
        if (qdcount != 1)
            continue;
        std::size_t off = 12;
        std::string echoed_name;
        if (!decode_dns_name(buf, off, echoed_name) || off + 4 > buf.size())
            continue;
        const std::uint16_t eqtype = read_u16(buf, off);
        const std::uint16_t eqclass = read_u16(buf, off + 2);
        off += 4;
        if (echoed_name != host || eqtype != qtype || eqclass != 1)
            continue; // question echo mismatch: reject spoofed reply

        const std::uint8_t rcode = static_cast<std::uint8_t>(flags & 0x0Fu);
        if (rcode != 0)
            return true; // authoritative error (e.g. NXDOMAIN): server responded, 0 IPs (fail-closed)

        const std::uint16_t ancount = read_u16(buf, 6);
        std::set<std::string> accepted_names{std::string(host)};
        std::string rr_name;
        for (std::uint16_t i = 0; i < ancount; ++i) {
            if (!decode_dns_name(buf, off, rr_name) || off + 10 > buf.size())
                break;
            const std::uint16_t rtype = read_u16(buf, off);
            const std::uint16_t rclass = read_u16(buf, off + 2);
            const std::uint32_t ttl = read_u32(buf, off + 4);
            const std::uint16_t rdlen = read_u16(buf, off + 8);
            off += 10;
            if (off + rdlen > buf.size())
                break;
            const bool owner_ok = accepted_names.contains(rr_name);
            if (owner_ok && rclass == 1 && rtype == 5) {
                // CNAME target extends the accepted owner chain.
                std::size_t cname_off = off;
                std::string target;
                if (decode_dns_name(buf, cname_off, target) && !target.empty())
                    accepted_names.insert(std::move(target));
            } else if (owner_ok && rclass == 1 && rtype == 1 && rdlen == 4) {
                net::IpAddr ip{.family = net::Family::V4};
                std::copy_n(buf.begin() + static_cast<std::ptrdiff_t>(off), 4, ip.bytes.begin());
                out_cidrs.push_back(net::Cidr{ip, 32});
                const std::uint32_t clamped = std::clamp(ttl, 1u, 86400u);
                min_ttl = min_ttl ? std::min(*min_ttl, clamped) : clamped;
            } else if (owner_ok && rclass == 1 && rtype == 28 && rdlen == 16) {
                net::IpAddr ip{.family = net::Family::V6};
                std::copy_n(buf.begin() + static_cast<std::ptrdiff_t>(off), 16, ip.bytes.begin());
                out_cidrs.push_back(net::Cidr{ip, 128});
                const std::uint32_t clamped = std::clamp(ttl, 1u, 86400u);
                min_ttl = min_ttl ? std::min(*min_ttl, clamped) : clamped;
            }
            off += rdlen;
        }
        return true;
    }
    return false;
}

void fallback_getaddrinfo(std::string_view host, std::vector<net::Cidr>& out_cidrs) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const std::string h(host);
    if (::getaddrinfo(h.c_str(), nullptr, &hints, &res) != 0 || !res)
        return;
    for (const addrinfo* p = res; p; p = p->ai_next) {
        if (p->ai_family == AF_INET && p->ai_addrlen >= sizeof(sockaddr_in)) {
            const auto* sin = reinterpret_cast<const sockaddr_in*>(p->ai_addr);
            const auto b4 = std::bit_cast<std::array<std::uint8_t, 4>>(sin->sin_addr);
            net::IpAddr ip{.family = net::Family::V4};
            std::ranges::copy(b4, ip.bytes.begin());
            out_cidrs.push_back(net::Cidr{ip, 32});
        } else if (p->ai_family == AF_INET6 && p->ai_addrlen >= sizeof(sockaddr_in6)) {
            const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(p->ai_addr);
            net::IpAddr ip{.family = net::Family::V6};
            ip.bytes = std::bit_cast<std::array<std::uint8_t, 16>>(sin6->sin6_addr);
            out_cidrs.push_back(net::Cidr{ip, 128});
        }
    }
    ::freeaddrinfo(res);
}

std::uint64_t now_wall_s() noexcept {
    const auto s = std::chrono::duration_cast<std::chrono::seconds>(
                       std::chrono::system_clock::now().time_since_epoch())
                       .count();
    return s > 0 ? static_cast<std::uint64_t>(s) : 0;
}

} // namespace

DnsResult resolve_domain(std::string_view raw_host) {
    DnsResult res;
    if (!is_valid_domain(raw_host))
        return res;
    const auto host = normalize_domain(raw_host);

    bool explicit_env = false;
    const auto ep = discover_nameserver(explicit_env);

    std::optional<std::uint32_t> min_ttl;
    if (ep) {
        const bool ok4 = query_udp(*ep, host, 1, res.cidrs, min_ttl);
        const bool ok6 = query_udp(*ep, host, 28, res.cidrs, min_ttl);
        res.responded = ok4 || ok6;
    }

    // Fallback to getaddrinfo (/etc/hosts) only when no explicit DNS server was
    // configured and UDP DNS did not answer.
    if (!res.responded && !explicit_env)
        fallback_getaddrinfo(host, res.cidrs);

    std::ranges::sort(res.cidrs);
    res.cidrs.erase(std::ranges::unique(res.cidrs).begin(), res.cidrs.end());
    res.ttl_s = min_ttl.value_or(60);
    return res;
}

std::expected<DomainSyncResult, std::string> sync_domain_into_set(const fs::path& pin_dir, std::uint32_t set_id,
                                                                  std::string_view host,
                                                                  std::optional<std::chrono::seconds> max_timeout) {
    const auto res = resolve_domain(host);
    DomainSyncResult out{.ttl_s = res.ttl_s, .responded = res.responded};
    std::uint64_t eff_s = res.ttl_s;
    if (max_timeout && max_timeout->count() > 0)
        eff_s = std::min<std::uint64_t>(eff_s, static_cast<std::uint64_t>(max_timeout->count()));
    const auto ttl = std::chrono::seconds(std::max<std::uint64_t>(1, eff_s));
    for (const auto& c : res.cidrs) {
        const auto text = c.to_string();
        if (auto r = dyn_set_op(pin_dir, set_id, ir::SetKind::Cidr, text, true, ttl); !r)
            return std::unexpected(r.error());
        out.cidrs.push_back(text);
    }
    return out;
}

// --- Background TTL/2 refresher ---------------------------------------------

struct DnsRefresher::Impl {
    fs::path state_dir;
    fs::path pin_dir;
    std::atomic<bool> stop_flag{false};
    std::mutex mu;
    std::condition_variable cv;
    std::thread thread;

    struct Tracked {
        std::uint32_t set_id = 0;
        std::set<std::string> cidrs;
        std::uint32_t last_ttl_s = 60;
        std::chrono::steady_clock::time_point next_refresh{};
    };

    // Cached active revision metadata.
    std::uint32_t cached_rev = 0;
    std::map<std::string, std::uint32_t> dynamic_cidr_ids;
    std::map<std::string, std::vector<std::string>> ir_domains;

    // Active tracked domains keyed by (set_name, host).
    std::map<std::pair<std::string, std::string>, Tracked> tracked;

    // O13: cursor-based `lfw_conns` reaper state (bounded per sweep).
    ConnsReapCursor conns_cursor;
    std::chrono::steady_clock::time_point last_reap{};

    // O14: lightweight stat()-based change tracking so 250 ms polling wakes
    // immediately after `lfwall load` / `set add` without idle JSON parsing.
    bool have_mtimes = false;
    fs::file_time_type state_mtime{};
    fs::file_time_type dyn_mtime{};
    std::chrono::steady_clock::time_point earliest_refresh{};

    static fs::file_time_type file_mtime(const fs::path& p) noexcept {
        std::error_code ec;
        const auto t = fs::last_write_time(p, ec);
        return ec ? fs::file_time_type::min() : t;
    }

    void remove_unclaimed(const std::string& set_name, std::uint32_t set_id, const std::set<std::string>& old_cidrs,
                          const std::set<std::string>& keep_cidrs, const std::string& exclude_host) {
        for (const auto& cidr : old_cidrs) {
            if (keep_cidrs.contains(cidr))
                continue;
            bool claimed = false;
            for (const auto& [k, tr] : tracked) {
                if (k.first == set_name && k.second != exclude_host && tr.cidrs.contains(cidr)) {
                    claimed = true;
                    break;
                }
            }
            if (!claimed)
                (void)dyn_set_op(pin_dir, set_id, ir::SetKind::Cidr, cidr, false, std::nullopt);
        }
    }

    void tick() {
        const auto now_check = std::chrono::steady_clock::now();
        const auto cur_state_mt = file_mtime(state_dir / "state.json");
        const auto cur_dyn_mt = file_mtime(state_dir / "dyn_sets.json");
        if (have_mtimes && cur_state_mt == state_mtime && cur_dyn_mt == dyn_mtime &&
            (tracked.empty() || now_check < earliest_refresh)) {
            return;
        }
        have_mtimes = true;
        state_mtime = cur_state_mt;
        dyn_mtime = cur_dyn_mt;

        const Store store(state_dir);
        const auto st = store.state();
        if (!st || st->active == 0) {
            cached_rev = 0;
            dynamic_cidr_ids.clear();
            ir_domains.clear();
            tracked.clear();
            earliest_refresh = {};
            return;
        }
        if (st->active != cached_rev) {
            const auto rev = store.revision(st->active);
            if (!rev)
                return;
            const auto img = fw::compiler::compile(rev->config);
            dynamic_cidr_ids.clear();
            ir_domains.clear();
            for (const auto& s : rev->config.sets) {
                if (!s.dynamic || s.kind != ir::SetKind::Cidr)
                    continue;
                if (const auto it = img.dynamic_ids.find(s.name); it != img.dynamic_ids.end()) {
                    dynamic_cidr_ids[s.name] = it->second;
                    if (!s.domains.empty())
                        ir_domains[s.name] = s.domains;
                }
            }
            cached_rev = st->active;
            // Force immediate refresh on revision change.
            tracked.clear();
        }
        if (dynamic_cidr_ids.empty()) {
            earliest_refresh = {};
            return;
        }

        // Collect desired domain targets: (set_name, host) -> (set_id, expires_at).
        struct Target {
            std::uint32_t set_id = 0;
            std::uint64_t expires_at = 0; // 0 = permanent
        };
        std::map<std::pair<std::string, std::string>, Target> desired;
        for (const auto& [set_name, hosts] : ir_domains) {
            const auto id_it = dynamic_cidr_ids.find(set_name);
            if (id_it == dynamic_cidr_ids.end())
                continue;
            for (const auto& h : hosts)
                desired[{set_name, h}] = Target{.set_id = id_it->second, .expires_at = 0};
        }

        const std::uint64_t now_w = now_wall_s();
        if (const auto persisted = store.dyn_sets()) {
            for (const auto& [set_name, entries] : *persisted) {
                const auto id_it = dynamic_cidr_ids.find(set_name);
                if (id_it == dynamic_cidr_ids.end())
                    continue;
                for (const auto& e : entries) {
                    const auto host = parse_domain_elem(e.elem);
                    if (!host)
                        continue;
                    if (e.expires_at != 0 && e.expires_at <= now_w)
                        continue;
                    auto& slot = desired[{set_name, *host}];
                    slot.set_id = id_it->second;
                    // Permanent (0) wins over finite expiry.
                    if (slot.expires_at != 0)
                        slot.expires_at = (e.expires_at == 0) ? 0 : std::max(slot.expires_at, e.expires_at);
                    else if (e.expires_at != 0 && !ir_domains.contains(set_name))
                        slot.expires_at = e.expires_at;
                }
            }
        }

        // Remove stale domains that were removed/flushed/expired.
        for (auto it = tracked.begin(); it != tracked.end();) {
            if (!desired.contains(it->first)) {
                remove_unclaimed(it->first.first, it->second.set_id, it->second.cidrs, {}, it->first.second);
                it = tracked.erase(it);
            } else {
                ++it;
            }
        }

        const auto now_m = std::chrono::steady_clock::now();
        auto next_earliest = std::chrono::steady_clock::time_point::max();
        for (const auto& [key, tgt] : desired) {
            if (stop_flag)
                return;
            auto [it, inserted] = tracked.try_emplace(key);
            auto& tr = it->second;
            tr.set_id = tgt.set_id;
            if (!inserted && now_m < tr.next_refresh) {
                next_earliest = std::min(next_earliest, tr.next_refresh);
                continue;
            }

            std::optional<std::chrono::seconds> max_ttl;
            if (tgt.expires_at != 0) {
                if (tgt.expires_at <= now_w) {
                    remove_unclaimed(key.first, tgt.set_id, tr.cidrs, {}, key.second);
                    tracked.erase(it);
                    continue;
                }
                max_ttl = std::chrono::seconds(tgt.expires_at - now_w);
            }

            const auto res = sync_domain_into_set(pin_dir, tgt.set_id, key.second, max_ttl);
            if (!res) {
                // BPF maps may not be mounted yet; retry soon.
                tr.next_refresh = now_m + std::chrono::seconds(2);
                next_earliest = std::min(next_earliest, tr.next_refresh);
                continue;
            }
            const std::set<std::string> next_set(res->cidrs.begin(), res->cidrs.end());
            remove_unclaimed(key.first, tgt.set_id, tr.cidrs, next_set, key.second);
            tr.cidrs = std::move(next_set);
            tr.last_ttl_s = res->ttl_s;
            const std::uint32_t wait_s =
                tr.cidrs.empty() ? std::min<std::uint32_t>(30, std::max<std::uint32_t>(2, res->ttl_s / 2))
                                 : std::max<std::uint32_t>(1, res->ttl_s / 2);
            tr.next_refresh = now_m + std::chrono::seconds(wait_s);
            next_earliest = std::min(next_earliest, tr.next_refresh);
        }
        earliest_refresh = (next_earliest == std::chrono::steady_clock::time_point::max()) ? now_m : next_earliest;
    }

    void run() {
        while (!stop_flag) {
            // H2 + O13: run cursor-bounded `lfw_conns` reaping every ~2 s
            // BEFORE DNS queries so slow/unreachable nameservers never starve
            // conns cleanup.
            const auto now = std::chrono::steady_clock::now();
            if (last_reap == std::chrono::steady_clock::time_point{} ||
                now - last_reap >= std::chrono::seconds(2)) {
                (void)reap_expired_conns(pin_dir, conns_cursor, 4096);
                last_reap = now;
            }
            tick();
            std::unique_lock lk(mu);
            cv.wait_for(lk, std::chrono::milliseconds(250), [&] { return stop_flag.load(); });
        }
    }
};

DnsRefresher::DnsRefresher(fs::path state_dir, fs::path pin_dir)
    : impl_(std::make_unique<Impl>()) {
    impl_->state_dir = std::move(state_dir);
    impl_->pin_dir = std::move(pin_dir);
}

DnsRefresher::~DnsRefresher() {
    stop();
}

void DnsRefresher::start() {
    impl_->thread = std::thread([p = impl_.get()] { p->run(); });
}

void DnsRefresher::stop() noexcept {
    if (!impl_)
        return;
    {
        std::lock_guard lk(impl_->mu);
        impl_->stop_flag = true;
    }
    impl_->cv.notify_all();
    if (impl_->thread.joinable())
        impl_->thread.join();
}

} // namespace fw::daemon
