#pragma once

// Compilateur IR → image des maps BPF d'une génération (layout provisoire,
// cf. xdp/abi.h). L'image est indépendante du noyau : les noms d'interfaces
// sont résolus en ifindex au chargement (daemon/loader).

#include "ir/ir.hpp"
#include "xdp/abi.h"

#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace fw::compiler {

struct ChainImage {
    ir::Hook hook = ir::Hook::Ingress;
    std::string iface;          // vide = toutes
    lfw_chain value{};
    std::size_t offload_prefix = 0; // règles éligibles en tête (6.1)
    std::size_t offload_eligible = 0;
};

struct RouteImage {
    std::uint32_t route_id = 0;
    std::string in_iface;       // vide = toutes (une entrée par interface d'arrivée)
    std::string via;
    lfw_route value{};
};

// Métadonnées de corrélation des logs (7.3 étage 2) : rule_id → origine.
struct RuleMeta {
    std::string ruleset;
    std::string chain;
    std::string name;
    std::string comment; // `with comment "…"` — corrélation des logs (7.3)
    SourceLoc loc;
};

// Tailles des maps internes d'une génération (5.1).
struct InnerSizes {
    std::uint32_t chains = 1, entries = 1, limits = 1, cidrs = 1, ports = 1, routes = 1, route_lpm = 1;
};

struct MapImage {
    std::vector<ChainImage> chains;
    std::vector<lfw_entry> entries;
    std::vector<lfw_limit> limits;            // [rule_id] puis [policy_limit] ; 0 inutilisé
    std::vector<lfw_lpm_key> cidrs;           // sets statiques + littéraux
    std::vector<std::pair<lfw_portmap_key, lfw_u64>> ports; // mots non nuls des bitmaps
    std::vector<RouteImage> routes;
    std::vector<std::pair<lfw_route_lpm_key, lfw_u32>> route_lpm; // P1: O(1) LPM dst-CIDR index -> routes[]
    lfw_route_meta route_meta{};                                  // P1: count, lpm_only, cacheable
    lfw_ct_timeouts ct_timeouts{};                                // M7.2 (10.4): global conntrack timeouts
    std::map<std::string, std::uint32_t> set_ids;      // sets nommés statiques
    std::map<std::string, std::uint32_t> dynamic_ids;  // sets dynamiques (maps dédiées)
    std::map<std::uint32_t, RuleMeta> rules;
    InnerSizes sizes;
    // `default drop|allow` (M3) : verdict de secours par hook quand aucune
    // chaîne ne couvre l'(ifindex, hook). 0xFF = non spécifié (défauts v1).
    std::array<lfw_u8, 2> hook_defaults{{0xFF, 0xFF}}; // [ingress, egress]

    [[nodiscard]] bool has_hook_defaults() const noexcept { return hook_defaults[0] != 0xFF || hook_defaults[1] != 0xFF; }

    // Dépassements des bornes de l'ABI (refus de déploiement) ; vide si OK.
    [[nodiscard]] std::vector<std::string> overflows() const;

    // La configuration utilise `state` ou `conns` : la table de flows (et
    // donc le hook TC egress qui l'alimente) est indispensable (6.2).
    [[nodiscard]] bool needs_flows() const noexcept;
};

[[nodiscard]] MapImage compile(const ir::Config& cfg);

// Paramètres GCRA d'un `limit N/fenêtre` : intervalle = fenêtre / N (≥ 1 ns),
// tolérance = fenêtre − intervalle (rafale de N paquets).
[[nodiscard]] lfw_limit gcra(const ir::Rate& r) noexcept;

// Éligibilité offload NIC d'une règle (6.1) : L3/L4 statiques uniquement.
[[nodiscard]] bool offload_eligible(const ir::Rule& r, const ir::Config& cfg);

} // namespace fw::compiler
