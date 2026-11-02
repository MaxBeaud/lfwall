#pragma once

// Table IANA embarquée (« Assigned Internet Protocol Numbers »), noms en
// minuscules. Les mots-clés IANA contenant un tiret ont un alias en `_`
// (`ipv6_icmp`) ; `icmpv6` est l'alias usuel de `ipv6-icmp`.

#include <array>
#include <cstdint>
#include <optional>
#include <string_view>
#include <utility>

namespace fw::proto {

struct Entry {
    std::string_view name;
    std::uint8_t number;
};

inline constexpr std::array table = std::to_array<Entry>({
    {"hopopt", 0},    {"icmp", 1},       {"igmp", 2},       {"ggp", 3},
    {"ipv4", 4},      {"ipip", 4},       {"st", 5},         {"tcp", 6},
    {"cbt", 7},       {"egp", 8},        {"igp", 9},        {"nvp", 11},
    {"pup", 12},      {"emcon", 14},     {"xnet", 15},      {"chaos", 16},
    {"udp", 17},      {"mux", 18},       {"hmp", 20},       {"prm", 21},
    {"xns_idp", 22},  {"rdp", 27},       {"irtp", 28},      {"iso_tp4", 29},
    {"netblt", 30},   {"dccp", 33},      {"xtp", 36},       {"ddp", 37},
    {"il", 40},       {"ipv6", 41},      {"sdrp", 42},      {"ipv6_route", 43},
    {"ipv6_frag", 44},{"idrp", 45},      {"rsvp", 46},      {"gre", 47},
    {"dsr", 48},      {"bna", 49},       {"esp", 50},       {"ah", 51},
    {"narp", 54},     {"mobile", 55},    {"tlsp", 56},      {"skip", 57},
    {"icmpv6", 58},   {"ipv6_icmp", 58}, {"ipv6_nonxt", 59},{"ipv6_opts", 60},
    {"cftp", 62},     {"sat_expak", 64}, {"kryptolan", 65}, {"rvd", 66},
    {"ippc", 67},     {"visa", 70},      {"ipcv", 71},      {"cpnx", 72},
    {"cphb", 73},     {"wsn", 74},       {"pvp", 75},       {"iso_ip", 80},
    {"vmtp", 81},     {"secure_vmtp", 82},{"vines", 83},    {"ttp", 84},
    {"iptm", 84},     {"nsfnet_igp", 85},{"dgp", 86},       {"tcf", 87},
    {"eigrp", 88},    {"ospf", 89},      {"ospfigp", 89},   {"sprite_rpc", 90},
    {"larp", 91},     {"mtp", 92},       {"ax25", 93},      {"ipip_old", 94},
    {"micp", 95},     {"etherip", 97},   {"encap", 98},     {"gmtp", 100},
    {"ifmp", 101},    {"pnni", 102},     {"pim", 103},      {"aris", 104},
    {"scps", 105},    {"qnx", 106},      {"an", 107},       {"ipcomp", 108},
    {"snp", 109},     {"compaq_peer", 110},{"ipx_in_ip", 111},{"vrrp", 112},
    {"pgm", 113},     {"l2tp", 115},     {"ddx", 116},      {"iatp", 117},
    {"stp", 118},     {"srp", 119},      {"uti", 120},      {"smp", 121},
    {"ptp", 123},     {"isis", 124},     {"fire", 125},     {"crtp", 126},
    {"crudp", 127},   {"sscopmce", 128}, {"iplt", 129},     {"sps", 130},
    {"pipe", 131},    {"sctp", 132},     {"fc", 133},       {"rsvp_e2e_ignore", 134},
    {"mobility_header", 135},{"udplite", 136},{"mpls_in_ip", 137},{"manet", 138},
    {"hip", 139},     {"shim6", 140},    {"wesp", 141},     {"rohc", 142},
    {"ethernet", 143},{"aggfrag", 144},  {"nsh", 145},
});

[[nodiscard]] constexpr std::optional<std::uint8_t> by_name(std::string_view name) noexcept {
    for (const auto& e : table)
        if (e.name == name)
            return e.number;
    return std::nullopt;
}

// Nom canonique (première entrée de la table pour ce numéro).
[[nodiscard]] constexpr std::optional<std::string_view> name_of(std::uint8_t number) noexcept {
    for (const auto& e : table)
        if (e.number == number)
            return e.name;
    return std::nullopt;
}

// Protocoles à ports (3.5.2) : seuls admis avec dport/sport/port.
[[nodiscard]] constexpr bool has_ports(std::uint8_t number) noexcept {
    return number == 6 || number == 17 || number == 33 || number == 132;
}

} // namespace fw::proto
