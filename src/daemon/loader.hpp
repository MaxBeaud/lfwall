#pragma once

// Chargement noyau : programmes XDP (ingress) et TC (egress, TCX ou repli
// clsact), maps épinglées, swap de génération.
//
// Implémentation libbpf (si disponible à la compilation) ; sinon toutes les
// opérations renvoient une erreur explicite. Routes (3.11) et offload NIC
// (6.1) : non appliqués à ce stade.

#include "compiler/maps.hpp"

#include <chrono>
#include <expected>
#include <optional>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

namespace fw::daemon {

struct AttachStatus {
    std::string iface;
    ir::Hook hook = ir::Hook::Ingress;
    std::string kernel;   // "XDP native (drv)", "XDP generic (skb)", "TC", "non attaché"
    std::string nic;      // "non demandé", "non supporté", "degraded", "N/M règles devancées"
};

struct DeployOptions {
    bool offload = true;
    std::vector<std::string> only_ifaces; // M7.5 (SPEC 10.5): canary deploy on these interfaces only
};

// Compteur de statistiques (M4.1) : `id` = rule_id, ou >= LFW_POLICY_ID_BASE
// pour une policy de chaîne.
struct StatCounter {
    std::uint32_t id = 0;
    std::uint64_t packets = 0;
    std::uint64_t bytes = 0;
};

struct StatsSnapshot {
    std::vector<StatCounter> counters;
    std::uint64_t ring_drops = 0; // pertes du ring buffer d'événements (lossy)
};

// Live conntrack flow snapshot (M7.1, SPEC 10.6 `lfwall flows`).
struct FlowEntry {
    std::uint8_t family = 0; // 4 or 6
    std::uint8_t proto = 0;
    std::string src;
    std::uint16_t sport = 0;
    std::string dst;
    std::uint16_t dport = 0;
    std::string state;       // "new" | "established" | "closing"
    std::uint64_t ttl_s = 0; // remaining seconds
    std::uint64_t timeout_s = 0;
    bool nat = false;
    std::string nat_src;     // original pre-SNAT source IP
    std::uint16_t nat_sport = 0;
};

class Loader {
public:
    virtual ~Loader() = default;

    // Écrit l'image dans la génération inactive, attache les interfaces
    // manquantes, puis bascule `lfw_active`. Retourne la nouvelle génération.
    [[nodiscard]] virtual std::expected<std::uint32_t, std::string> deploy(const compiler::MapImage& img,
                                                                           const DeployOptions& opts) = 0;
    // Bascule vers une génération déjà en place (rollback d'un pas, 5.1) :
    // une seule écriture de `lfw_active`, aucun rechargement.
    [[nodiscard]] virtual std::expected<void, std::string> switch_to(std::uint32_t generation) = 0;
    // M7.5 (SPEC 10.5): promote active canary generation to all target interfaces.
    [[nodiscard]] virtual std::expected<void, std::string> promote(std::uint32_t canary_gen,
                                                                   const compiler::MapImage& img) = 0;
    // M7.5 (SPEC 10.5): abort active canary, clear lfw_active_if, invalidate
    // canary slot, and detach interfaces not covered by production (`prod_img`).
    [[nodiscard]] virtual std::expected<void, std::string> abort_canary(std::uint32_t canary_gen,
                                                                        const compiler::MapImage* prod_img) = 0;
    [[nodiscard]] virtual std::expected<void, std::string> unload(bool force) = 0;
    [[nodiscard]] virtual std::vector<AttachStatus> status() const = 0;

    // Stats (M4.1) : lit les maps épinglées `lfw_stats` (PERCPU_HASH, toutes
    // les clés, somme sur les CPUs) et `lfw_ring_drops` (PERCPU_ARRAY).
    [[nodiscard]] virtual std::expected<StatsSnapshot, std::string> read_stats() const = 0;
    // Conntrack table dump (M7.1, SPEC 10.6): reads pinned `lfw_flows` + `lfw_ct_timeouts`.
    [[nodiscard]] virtual std::expected<std::vector<FlowEntry>, std::string> read_flows() const = 0;

    // Sets dynamiques (7.2), hors génération.
    // `timeout` : expiration automatique (fail2ban-style), vérifiée au lookup.
    [[nodiscard]] virtual std::expected<void, std::string> set_add(std::uint32_t set_id, ir::SetKind kind,
                                                                   std::string_view elem,
                                                                   std::optional<std::chrono::seconds> timeout) = 0;
    [[nodiscard]] virtual std::expected<void, std::string> set_remove(std::uint32_t set_id, ir::SetKind kind,
                                                                      std::string_view elem) = 0;
    [[nodiscard]] virtual std::expected<void, std::string> set_flush(std::uint32_t set_id, ir::SetKind kind) = 0;
};

// `bpf_elf` : contenu de lfwall.bpf.o, lu en mémoire avant l'abandon des
// capacités (aucun accès fichier ensuite) ; `pin_dir` : /sys/fs/bpf/lfwall ; `meta_dir` :
// répertoire d'état du démon (système de fichiers ordinaire, pas bpffs).
[[nodiscard]] std::unique_ptr<Loader> make_loader(std::string bpf_elf, std::filesystem::path pin_dir,
                                                  std::filesystem::path meta_dir);

[[nodiscard]] std::filesystem::path default_bpf_object();
// $LFWALL_PIN_DIR, sinon /sys/fs/bpf/lfwall.
[[nodiscard]] std::filesystem::path default_pin_dir();

// Écrit/supprime un élément dans les sets dynamiques ÉPINGLÉS (hors génération,
// v<ABI>) — utilisable sans l'objet BPF en mémoire (slow path du démon).
// `action` : "add" | "remove" ; `timeout` : expiration (add seulement).
[[nodiscard]] std::expected<void, std::string> dyn_set_op(std::filesystem::path pin_dir, std::uint32_t set_id,
                                                           ir::SetKind kind, std::string_view elem, bool add,
                                                           std::optional<std::chrono::seconds> timeout);
// Présence d'un élément dans un set dynamique épinglé (réponses à fw.set():contains).
[[nodiscard]] std::expected<bool, std::string> dyn_set_contains(std::filesystem::path pin_dir, std::uint32_t set_id,
                                                                 ir::SetKind kind, std::string_view elem);

// H2 + O13: cursor-based daemon-side reaper for expired/idle `lfw_conns`
// entries (tat <= now_ns), strictly bounded to `scan_budget` map lookups per
// sweep. Active flooders (tat > now_ns) are never evicted (S2 fail-closed).
struct ConnsReapCursor {
    lfw_conns_key last{};
    bool active = false;
};

std::size_t reap_expired_conns(const std::filesystem::path& pin_dir, ConnsReapCursor& cursor,
                               std::size_t scan_budget = 4096);

} // namespace fw::daemon
