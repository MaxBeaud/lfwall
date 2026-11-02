#include "common/net.hpp"

#include <arpa/inet.h>

#include <charconv>
#include <format>

namespace fw::net {

namespace {

void mask(IpAddr& a, unsigned prefix) {
    const unsigned bytes = a.max_prefix() / 8;
    for (unsigned i = 0; i < bytes; ++i) {
        const unsigned bit = i * 8;
        if (bit >= prefix)
            a.bytes[i] = 0;
        else if (prefix - bit < 8)
            a.bytes[i] &= static_cast<std::uint8_t>(0xFFu << (8 - (prefix - bit)));
    }
}

} // namespace

std::optional<IpAddr> IpAddr::parse(std::string_view text) {
    // inet_pton exige une chaîne terminée par NUL.
    const std::string s(text);
    IpAddr a;
    if (s.contains(':')) {
        a.family = Family::V6;
        if (::inet_pton(AF_INET6, s.c_str(), a.bytes.data()) != 1)
            return std::nullopt;
    } else {
        a.family = Family::V4;
        if (::inet_pton(AF_INET, s.c_str(), a.bytes.data()) != 1)
            return std::nullopt;
    }
    return a;
}

std::string IpAddr::to_string() const {
    char buf[INET6_ADDRSTRLEN]{};
    ::inet_ntop(family == Family::V4 ? AF_INET : AF_INET6, bytes.data(), buf, sizeof buf);
    return buf;
}

std::optional<Cidr> Cidr::parse(std::string_view text) {
    const auto slash = text.find('/');
    if (slash == std::string_view::npos)
        return std::nullopt;
    auto addr = IpAddr::parse(text.substr(0, slash));
    if (!addr)
        return std::nullopt;
    const auto ptext = text.substr(slash + 1);
    unsigned prefix = 0;
    const auto [end, ec] = std::from_chars(ptext.data(), ptext.data() + ptext.size(), prefix);
    if (ec != std::errc{} || end != ptext.data() + ptext.size() || prefix > addr->max_prefix())
        return std::nullopt;
    mask(*addr, prefix);
    return Cidr{*addr, static_cast<std::uint8_t>(prefix)};
}

bool Cidr::has_host_bits(std::string_view text) {
    const auto c = parse(text);
    if (!c)
        return false;
    const auto raw = IpAddr::parse(text.substr(0, text.find('/')));
    return raw && raw->bytes != c->addr.bytes;
}

std::string Cidr::to_string() const {
    return std::format("{}/{}", addr.to_string(), prefix);
}

} // namespace fw::net
