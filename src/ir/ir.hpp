#pragma once

// IR résolu (3.10) : la sortie du résolveur, après include, expansion des
// macros, héritage des rulesets/routesets et mise en DNF. C'est l'unique
// entrée du compilateur de maps — il n'a pas à connaître la provenance.

#include "common/diagnostic.hpp"
#include "common/json.hpp"
#include "common/net.hpp"

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace fw::ir {

enum class Verdict : std::uint8_t { Allow, Drop, Inspect, Reject };

// `reject with …` (10.1) : type d'erreur forcé ; Auto = selon le protocole.
enum class RejectKind : std::uint8_t { Auto = 0, TcpReset = 1, IcmpPortUnreachable = 2, IcmpAdminProhibited = 3 };
enum class Hook : std::uint8_t { Ingress, Egress };

[[nodiscard]] std::string_view to_string(Verdict v) noexcept;
[[nodiscard]] std::string_view to_string(Hook h) noexcept;

// Masque d'états de flow (`state`).
namespace state {
inline constexpr std::uint32_t New = 1u << 0;
inline constexpr std::uint32_t Established = 1u << 1;
inline constexpr std::uint32_t Related = 1u << 2;
inline constexpr std::uint32_t Invalid = 1u << 3;
} // namespace state

struct PortRange {
    std::uint16_t lo = 0;
    std::uint16_t hi = 0;
    friend auto operator<=>(const PortRange&, const PortRange&) = default;
};

struct LenRange {
    std::uint32_t lo = 0;
    std::uint32_t hi = 0;
    friend auto operator<=>(const LenRange&, const LenRange&) = default;
};

// N événements par fenêtre de `window_s` secondes (`10/s`, `1k/m`, `10/1m`).
struct Rate {
    std::uint64_t count = 0;
    std::uint32_t window_s = 1;
    friend auto operator<=>(const Rate&, const Rate&) = default;
};

// Référence à un set nommé de la table `Config::sets`.
struct SetRef {
    std::string name;
    friend auto operator<=>(const SetRef&, const SetRef&) = default;
};

using AddrSpec = std::variant<SetRef, std::vector<net::Cidr>>;
using PortSpec = std::variant<SetRef, std::vector<PortRange>>;

// TCP: all flags in mask must be set (value == mask).
struct TcpFlags {
    std::uint8_t mask = 0;
    std::uint8_t value = 0;
    friend bool operator==(const TcpFlags&, const TcpFlags&) = default;
};

// ICMP/ICMPv6: type, optional code (0xFF = any).
struct IcmpType {
    std::uint8_t type = 0;
    std::uint8_t code = 0xFF;
    friend bool operator==(const IcmpType&, const IcmpType&) = default;
};

// Condition élémentaire, éventuellement niée (`not` sur un matcher simple, 3.5.3).
template <typename T>
struct Cond {
    T value{};
    bool negated = false;
    friend bool operator==(const Cond&, const Cond&) = default;
};

// Une conjonction de la DNF.
struct Match {
    std::optional<Cond<AddrSpec>> from, to;
    std::optional<Cond<std::uint8_t>> proto;
    std::optional<Cond<PortSpec>> dport, sport; // `port` est normalisé en dport
    std::optional<Cond<std::uint32_t>> state;   // masque de state::*
    std::optional<Cond<LenRange>> len;
    std::optional<Cond<Rate>> conns;
    std::optional<Cond<TcpFlags>> tcp_flags;    // tous les flags du masque posés
    std::optional<Cond<IcmpType>> icmp;         // type [+code] icmp/icmpv6
    std::optional<Cond<std::uint8_t>> frag;     // 1 = fragment non initial
    std::optional<Cond<PortSpec>> vlan;         // tag 802.1Q externe (0 = non taggé) — v7
    std::optional<Cond<PortSpec>> cvlan;        // C-tag QinQ interne — v7
    friend bool operator==(const Match&, const Match&) = default;

    [[nodiscard]] bool empty() const noexcept {
        return !from && !to && !proto && !dport && !sport && !state && !len && !conns && !tcp_flags &&
               !icmp && !frag && !vlan && !cvlan;
    }
};

struct Modifiers {
    bool log = false;
    bool counter = false;
    std::optional<std::uint32_t> ttl_s;  // inspect : TTL du verdict en cache
    std::optional<std::uint32_t> timeout_s; // allow : conntrack flow timeout override (10.4)
    Verdict on_miss = Verdict::Drop;     // inspect : verdict provisoire
    std::optional<Rate> limit;           // token bucket par règle
    std::optional<Rate> log_rate;        // `with log rate N/s` : GCRA sur les événements de log (implique log)
    RejectKind reject_kind = RejectKind::Auto; // `reject with tcp-reset|…` (10.1)
    std::string comment;                 // `with comment "…"` — corrélation des logs (7.3)
    friend bool operator==(const Modifiers&, const Modifiers&) = default;
};

inline constexpr std::uint32_t default_inspect_ttl_s = 30;

struct Rule {
    std::uint32_t id = 0;         // rule_id unique dans la génération
    std::string name;             // explicite ou auto-généré (3.6)
    bool auto_named = false;
    std::string ruleset;          // ruleset d'origine (traçabilité)
    Verdict verdict = Verdict::Drop;
    std::vector<Match> dnf;       // OR des conjonctions ; vide = matche tout
    Modifiers mods;
    SourceLoc loc;                // position d'usage pour les règles de macro
};

struct Policy {
    Verdict verdict = Verdict::Drop;
    Modifiers mods;
    std::string ruleset;
    SourceLoc loc;
};

// NAT IPv4 (10.2) : SNAT seulement (DNAT = v2), clause de chaîne egress.
// `Masquerade` prend l'adresse courante de l'interface de la chaîne, relue au
// déploiement (loader) ; `Snat` porte une adresse fixe.
enum class NatKind : std::uint8_t { None = 0, Masquerade = 1, Snat = 2 };

struct Nat {
    NatKind kind = NatKind::None;
    std::optional<net::IpAddr> address; // Snat uniquement
    friend bool operator==(const Nat&, const Nat&) = default;
};

struct Chain {
    std::string name;             // nom déclaré, ou `hook@iface` pour une anonyme
    bool named = false;
    Hook hook = Hook::Ingress;
    std::string iface;            // vide = toutes les interfaces du hook
    Policy policy;
    Nat nat;                      // NAT IPv4 de la chaîne (10.2)
    std::vector<Rule> rules;      // ordre de fusion
    SourceLoc loc;

    // Point d'entrée Luau de `policy inspect` (4.1).
    [[nodiscard]] std::string policy_function() const;
};

struct Route {
    std::uint32_t id = 0;
    std::string name;
    bool auto_named = false;
    std::string routeset;
    std::vector<std::string> in_ifaces; // interfaces d'arrivée ; vide = toutes
    std::vector<Match> dnf;
    std::optional<net::IpAddr> gateway;
    std::string via;
    SourceLoc loc;
};

enum class SetKind : std::uint8_t { Cidr, Port };

struct Set {
    std::string name;
    SetKind kind = SetKind::Cidr;
    bool dynamic = false;
    std::vector<net::Cidr> cidrs;     // kind == Cidr, trié, dédupliqué
    std::vector<PortRange> ports;     // kind == Port, trié, dédupliqué
    std::vector<std::string> domains; // M7.4 (10.3): DNS domains resolved into dynamic CIDR set
    std::string scope;                // ruleset de déclaration
    SourceLoc loc;

    [[nodiscard]] std::size_t size() const noexcept {
        return kind == SetKind::Cidr ? (cidrs.size() + domains.size()) : ports.size();
    }
};

// Global conntrack timeouts (SPEC 10.4): optional overrides in seconds.
struct CtTimeouts {
    std::optional<std::uint32_t> default_s;
    std::optional<std::uint32_t> tcp_new_s;
    std::optional<std::uint32_t> tcp_established_s;
    std::optional<std::uint32_t> tcp_closing_s;
    std::optional<std::uint32_t> udp_s;
    std::optional<std::uint32_t> icmp_s;

    [[nodiscard]] bool empty() const noexcept {
        return !default_s && !tcp_new_s && !tcp_established_s && !tcp_closing_s && !udp_s && !icmp_s;
    }
    friend bool operator==(const CtTimeouts&, const CtTimeouts&) = default;
};

struct Config {
    int version = 1;
    std::string root_ruleset;              // ruleset racine compilé
    std::string root_routeset;
    std::vector<std::string> rulesets;     // rulesets compilés (linéarisation)
    std::vector<std::string> routesets;
    std::vector<Set> sets;                 // triés par nom
    std::vector<Chain> chains;             // triées par (hook, iface)
    std::vector<Route> routes;             // ordre de fusion
    std::string source_file;

    // `default drop|allow` (M3) : verdict par défaut des (ifindex, hook)
    // sans chaîne, pour les deux hooks (inspect interdit). Absent : défauts
    // fixes des hooks v1 (drop ingress / allow egress).
    std::optional<Verdict> default_verdict;
    CtTimeouts ct_timeouts;                // global conntrack timeouts (10.4)

    // Fonctions Luau attendues : une par règle inspect + policy inspect.
    [[nodiscard]] std::vector<std::string> inspect_functions() const;
    [[nodiscard]] const Set* find_set(std::string_view name) const;
};

// Sérialisation JSON déterministe (golden files, `check --json`, révisions).
// `from_json(to_json(c)) == c` : le rollback redéploie l'IR stocké (3.4).
inline constexpr int ir_schema = 1;
[[nodiscard]] json::Value to_json(const Config& cfg);
[[nodiscard]] std::expected<Config, std::string> from_json(const json::Value& v);

} // namespace fw::ir
