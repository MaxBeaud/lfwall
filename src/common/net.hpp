#pragma once

#include <array>
#include <compare>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace fw::net {

enum class Family : std::uint8_t { V4, V6 };

// Adresse IP en ordre réseau ; une IPv4 occupe les 4 premiers octets.
struct IpAddr {
    Family family = Family::V4;
    std::array<std::uint8_t, 16> bytes{};

    [[nodiscard]] static std::optional<IpAddr> parse(std::string_view text);
    [[nodiscard]] std::string to_string() const;
    [[nodiscard]] constexpr unsigned max_prefix() const noexcept {
        return family == Family::V4 ? 32 : 128;
    }
    friend auto operator<=>(const IpAddr&, const IpAddr&) = default;
};

// Préfixe CIDR, normalisé : les bits d'hôte sont mis à zéro.
struct Cidr {
    IpAddr addr;
    std::uint8_t prefix = 0;

    // nullopt si l'adresse ou le préfixe est invalide.
    [[nodiscard]] static std::optional<Cidr> parse(std::string_view text);
    [[nodiscard]] std::string to_string() const;
    // Vrai si `text` avait des bits d'hôte non nuls (avant normalisation).
    [[nodiscard]] static bool has_host_bits(std::string_view text);
    friend auto operator<=>(const Cidr&, const Cidr&) = default;
};

} // namespace fw::net
