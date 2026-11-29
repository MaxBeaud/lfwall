#pragma once

// Slow path (3.6, étapes 3-4) : le fil de lfwalld qui consomme le ring buffer
// `lfw_events`, dispatche chaque événement inspect à un worker Luau lancé par
// le spawner (8.1), puis écrit la décision dans le cache `lfw_verdicts`.
//
// - Un pool borné de workers ; un événement sans worker libre est perdu — le
//   noyau lui a déjà appliqué le verdict provisoire `on-miss` (fail-closed).
// - Snapshot de configuration : révision active de l'état persistant (jamais
//   de relecture des `.fw`, 3.4) + script Luau rechargé pour le bytecode. Le
//   changement est détecté par l'époque `lfw_epoch`, incrémentée par le
//   chargeur AVANT chaque bascule (v5) ; un changement tue tous les workers.
// - Un avis worker (allow/drop) est mis en cache avec le TTL de la règle
//   (défaut 30 s) et la génération (époque) de l'événement ; exception,
//   timeout ou retour `nil` → policy de la chaîne + alerte (3.6 — non mis en
//   cache si cette policy est `inspect`).
// - Une réponse arrivant pour une génération périmée est ignorée (jamais
//   écrite) : le cache ne peut jamais servir un verdict d'ancienne config.

#include "daemon/loader.hpp"
#include "daemon/spawner.hpp"
#include "daemon/state.hpp"
#include "ir/ir.hpp"
#include "xdp/abi.h"

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <expected>
#include <filesystem>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>

namespace fw::daemon {

// S8 : clé GCRA des lignes `fw.log` émises par les workers Luau. La map
// `log_gcra` est partagée avec les événements noyau (règle/policy) ; les deux
// espaces de clés sont séparés par le bit 31 :
//   - bit 31 = 0 : événements noyau, clé = rule_id brut (0 = policy) ;
//   - bit 31 = 1 : `fw.log` des workers, clé = rule_id | 0x8000'0000
//     (0x8000'0000 = log hors d'une inspection, clé de repli).
// Les rule_id noyau tiennent largement sous 2^31 (bornés par le nombre
// d'entrées compilées) : le OU ne peut créer aucune collision entre espaces.
constexpr std::uint32_t fwlog_gcra_key(const std::uint32_t rule_id) noexcept {
    return rule_id | 0x8000'0000u;
}

struct SlowPathOptions {
    std::filesystem::path state_dir = default_state_dir();
    std::filesystem::path pin_dir = default_pin_dir(); // racine ; maps épinglées sous v<ABI>
    std::string inspect_bin;      // chemin de lfwall-inspect (spawner) ; vide = slow path désactivé
    std::string user;             // utilisateur cible des workers (vide = pas de setuid)
    unsigned max_workers = 4;     // taille du pool de workers
    std::size_t max_pending = 1024; // inspections en vol max ; au-delà : événement perdu (on-miss déjà appliqué)
    std::chrono::milliseconds worker_timeout{250}; // délai de réponse accordé à un worker (8.1)
    std::chrono::milliseconds budget{50}; // budget CPU Luau par appel (8.1)
    std::chrono::milliseconds tick{25};   // granularité de la boucle (timeouts + époque)
};

// Métadonnées résolues d'une règle inspect (3.6 « noms et logs »).
struct SlowPathRuleInfo {
    std::string name;
    std::uint32_t ttl_s = ir::default_inspect_ttl_s;
    std::optional<ir::Rate> log_rate; // `with log rate N/s` — GCRA côté exporteurs (M4.2)
    std::string ruleset;              // ruleset d'origine (traçabilité 3.4, filtre monitor --ruleset)
    std::string comment;              // O44: rule comment for observability logs
};

// Policy résolue d'une chaîne (fallback des avis manquants, 3.6) :
// `policy_function` non vide seulement si la policy est `inspect`.
struct SlowPathChainInfo {
    std::uint8_t policy_verdict = LFW_DROP;
    std::string policy_function;
    std::string name; // nom de la chaîne (pour M4.1 monitor : filtre --chain)
    std::optional<ir::Rate> log_rate; // `policy … with log rate N/s`
    std::string ruleset;              // ruleset déclarant la policy (filtre monitor --ruleset)
    std::string comment;              // O44: policy comment for observability logs
};

// Metadata for a set in the active revision (D6: fw.set() from Luau).
// Static sets keep their compiled elements in the snapshot so `contains()`
// works on any set without touching BPF maps; `add`/`remove` require dynamic.
struct SlowPathSetInfo {
    std::uint32_t id = 0;
    ir::SetKind kind = ir::SetKind::Cidr;
    bool dynamic = false;
    std::vector<net::Cidr> cidrs;
    std::vector<ir::PortRange> ports;
};

// Image côté démon de la configuration active, reconstruite à chaque époque.
// `generation` (génération de maps de l'état) et `active_revision` servent à
// valider le snapshot contre les maps épinglées : l'état est écrit APRÈS la
// bascule (bump → lfw_active → attachements → save), un instantané lus trop
// tôt décrirait l'ancienne config sous la nouvelle époque.
struct SlowPathSnapshot {
    std::uint32_t epoch = 0;
    std::uint32_t generation = 0;      // lfw_active attendu (état persistant)
    std::uint32_t active_revision = 0; // 0 = rien de déployé
    std::map<std::uint32_t, SlowPathRuleInfo> rules; // rule_id → nom/ttl
    // (ifindex, hook) → policy ; ifindex 0 = chaîne sans `on` (toutes).
    std::map<std::pair<std::uint32_t, unsigned>, SlowPathChainInfo> chains;
    std::map<std::string, SlowPathSetInfo> sets; // nom → id/kind/dynamic (D6)
    std::optional<luau::Script> script; // absent : aucun worker, tout inspect → policy (alerte)
    // M7.5 (SPEC 10.5): optional canary overlay for interfaces routed via lfw_active_if.
    std::uint32_t canary_revision = 0; // 0 = aucun canary actif
    std::set<std::uint32_t> canary_ifindices;
    std::map<std::uint32_t, SlowPathRuleInfo> canary_rules;
    std::map<std::pair<std::uint32_t, unsigned>, SlowPathChainInfo> canary_chains;
};

// Clé de cache de verdicts orientée « telle que vue », construite directement
// depuis les champs de l'événement (aucun re-parse, 8.1).
[[nodiscard]] lfw_verdict_key flow_key_from_event(const lfw_event& ev) noexcept;

// Snapshot depuis l'état persistant : révision active (jamais de relecture
// des `.fw`, 3.4 — l'IR stocké porte les rule_id), script du `LoadRequest`
// rechargé pour le bytecode. Un script absent/illisible n'est pas une erreur
// : le snapshot est rendu sans script (tout inspect prend la policy, avec
// alerte) et *warn* le dit.
[[nodiscard]] std::expected<std::shared_ptr<const SlowPathSnapshot>, std::string>
build_snapshot(std::uint32_t epoch, const Store& store, std::string& warn);

// Chemin de lfwall-inspect : $LFWALL_INSPECT_BIN, sinon l'install par défaut.
[[nodiscard]] std::filesystem::path default_inspect_bin();

// M4.1 : événement de log (type=0) résolu en noms, prêt à être sérialisé
// par un client `monitor`.
struct LogEvent {
    std::uint64_t ts_ns = 0;
    std::uint32_t epoch = 0;
    std::uint32_t rule_id = 0;
    std::string rule;   // nom de la règle ; rule_id 0 = policy_<chaîne>
    std::string chain;
    std::string ruleset; // ruleset d'origine de la règle (ou de la policy) — filtre --ruleset
    std::string comment; // O44: optional rule/policy comment
    std::uint32_t ifindex = 0;
    std::string iface;
    unsigned hook = 0;  // 0 = ingress, 1 = egress
    std::uint8_t verdict = 0; // lfw_verdict
    std::uint8_t proto = 0;
    unsigned family = 0;
    std::string src, dst;
    std::uint16_t sport = 0, dport = 0;
    std::uint16_t len = 0;
};

// File bornée d'événements pour un abonné `monitor` (M4.1) : push non bloquant
// (plein → événement perdu et compté, le ring noyau est déjà lossy).
class LogEventQueue {
public:
    explicit LogEventQueue(std::size_t cap) : cap_(cap) {}
    LogEventQueue(const LogEventQueue&) = delete;
    LogEventQueue& operator=(const LogEventQueue&) = delete;

    void push(LogEvent ev);
    // nul si le délai est dépassé sans événement.
    std::optional<LogEvent> pop_for(std::chrono::milliseconds wait);
    [[nodiscard]] std::uint64_t dropped() const;

private:
    mutable std::mutex mu;
    std::condition_variable cv;
    std::deque<LogEvent> q;
    std::size_t cap_;
    std::uint64_t dropped_ = 0;
};

// Sérialisation d'un événement de log en une ligne JSON (M4.1, stream monitor).
[[nodiscard]] std::string log_event_json(const LogEvent& ev);

class SlowPath {
public:
    // Possède le spawner (forké avant la chute des capacités de lfwalld) :
    // il meurt avec le slow path, après l'arrêt du fil.
    SlowPath(SlowPathOptions opts, std::unique_ptr<Spawner> spawner);
    ~SlowPath();
    SlowPath(const SlowPath&) = delete("un slow path a un propriétaire unique");
    SlowPath& operator=(const SlowPath&) = delete("un slow path a un propriétaire unique");

    void start();          // lance le fil (APRÈS drop_caps : capacités par thread)
    void stop() noexcept;  // demande l'arrêt et joint le fil ; tue les workers

    // M4.1 : s'abonner aux événements de log (fan-out depuis le fil du slow
    // path, seul consommateur du ring noyau).
    [[nodiscard]] std::shared_ptr<LogEventQueue> subscribe_logs();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace fw::daemon
