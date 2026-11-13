#pragma once

// Analyse de petits lexèmes partagée (nombres, unités de temps).

#include <charconv>
#include <concepts>
#include <cstdint>
#include <optional>
#include <string_view>

namespace fw {

// Entier non signé occupant tout `s` (ni signe, ni blanc, ni reste) ;
// nullopt si vide, invalide ou hors de T.
template <std::unsigned_integral T>
[[nodiscard]] constexpr std::optional<T> parse_uint(std::string_view s, int base = 10) noexcept {
    T v{};
    // Itérateurs de la vue : pas d'arithmétique de pointeur (borne portée par s).
    const auto [end, ec] = std::from_chars(s.begin(), s.end(), v, base);
    if (s.empty() || ec != std::errc{} || end != s.end())
        return std::nullopt;
    return v;
}

// Unité de durée du DSL (`s`, `m`, `h`) → secondes ; nullopt si inconnue.
[[nodiscard]] constexpr std::optional<std::uint64_t> unit_seconds(char unit) noexcept {
    switch (unit) {
    case 's': return 1;
    case 'm': return 60;
    case 'h': return 3600;
    default: return std::nullopt;
    }
}

// `N` + unité (`30s`, `5m`, `1h`) → secondes ; nullopt si invalide, nul ou
// au-delà de `max`.
[[nodiscard]] constexpr std::optional<std::uint64_t> parse_duration_s(std::string_view s,
                                                                      std::uint64_t max = UINT32_MAX) noexcept {
    if (s.size() < 2)
        return std::nullopt;
    const auto mult = unit_seconds(s.back());
    const auto n = parse_uint<std::uint64_t>(s.substr(0, s.size() - 1));
    if (!mult || !n || *n == 0 || *n > max / *mult)
        return std::nullopt;
    return *n * *mult;
}

} // namespace fw
