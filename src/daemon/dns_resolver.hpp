#pragma once

// M7.4 (SPEC 10.3): Domain sets & DNS allowlist.
//
// Resolves domain names (A/AAAA) via UDP RFC 1035 DNS queries (using
// $LFWALL_DNS_SERVER if set, else /etc/resolv.conf, with getaddrinfo fallback
// for /etc/hosts when no UDP server is reachable), writes resolved CIDRs into
// `lfw_dyn_cidrs` with TTL = DNS TTL, and refreshes active domains at TTL/2 in
// a background daemon thread. Fail-closed: NXDOMAIN / empty answers remove
// stale IPs and leave the set empty.

#include "common/net.hpp"

#include <chrono>
#include <cstdint>
#include <expected>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace fw::daemon {

// Validate and normalize a DNS hostname (lowercase, strip trailing dot).
[[nodiscard]] bool is_valid_domain(std::string_view host) noexcept;
[[nodiscard]] std::string normalize_domain(std::string_view host);

// Parse a `"domain:<host>"` element string (used by CLI, Luau `fw.set()`, and
// `dyn_sets.json`). Returns normalized hostname or std::nullopt if not a domain
// element or if the hostname is invalid.
[[nodiscard]] std::optional<std::string> parse_domain_elem(std::string_view elem);

// Check whether `elem` starts with the `"domain:"` prefix (case-insensitive).
[[nodiscard]] bool is_domain_elem(std::string_view elem) noexcept;

struct DnsResult {
    std::vector<net::Cidr> cidrs;
    std::uint32_t ttl_s = 60;
    bool responded = false; // true if a DNS server answered (even NXDOMAIN / empty)
};

// Resolve A and AAAA records for `host` with their minimum DNS TTL.
[[nodiscard]] DnsResult resolve_domain(std::string_view host);

// Resolve `host` and write all resulting CIDRs into `lfw_dyn_cidrs` under
// `set_id` with timeout = min(dns_ttl, max_timeout).
struct DomainSyncResult {
    std::vector<std::string> cidrs;
    std::uint32_t ttl_s = 60;
    bool responded = false;
};

[[nodiscard]] std::expected<DomainSyncResult, std::string>
sync_domain_into_set(const std::filesystem::path& pin_dir, std::uint32_t set_id, std::string_view host,
                     std::optional<std::chrono::seconds> max_timeout = std::nullopt);

// Periodic TTL/2 background refresher owned by lfwalld.
class DnsRefresher {
public:
    DnsRefresher(std::filesystem::path state_dir, std::filesystem::path pin_dir);
    ~DnsRefresher();

    DnsRefresher(const DnsRefresher&) = delete;
    DnsRefresher& operator=(const DnsRefresher&) = delete;

    void start();
    void stop() noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace fw::daemon
