#pragma once

// Protocole binaire parent <-> worker d'inspection Luau (spec 8.1).
//
// Transport : SOCK_SEQPACKET (un message par send/recv). La longueur reste
// présente dans l'en-tête, pour validation et pour permettre un repli STREAM.
//
// Message : u32 len (octets totaux, en-tête compris) | u8 type | corps.
// Tous les entiers sont little-endian.
//
//   INIT    (parent -> worker) : u32 budget_ms, u64 mem_limit, u32 bytecode_len, bytecode
//   READY   (worker -> parent) : u8 ok, u16 err_len, err
//   EVENT   (parent -> worker) : u64 req_id, u8 hook (0 ingress, 1 egress), u32 ip_len,
//                                u16 iface_len+iface, u16 rule_len+rule, u16 frame_len+frame
//   VERDICT (worker -> parent) : u64 req_id, u8 result (0 allow, 1 drop, 2 sans avis),
//                                u16 err_len, err

#include "ir/ir.hpp"
#include "luau/inspect.hpp"

#include <chrono>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <vector>

namespace fw::daemon {

enum class MsgType : std::uint8_t {
    Init = 1,
    Ready = 2,
    Event = 3,
    Verdict = 4,
    SetOp = 5, // D6 : fw.set() Luau → démon (add/remove/contains sur set dynamic)
    Log = 6,   // M4.2 : fw.log() Luau → démon (événement de log applicatif)
    SetOpAck = 7, // D6 : réponse du démon à un SetOp
};

inline constexpr std::size_t header_size = 5;            // u32 len + u8 type
inline constexpr std::size_t max_init_size = 1u << 20;   // 1 MiB
inline constexpr std::size_t max_other_size = 8u << 10;  // 8 KiB
inline constexpr std::size_t max_frame_size = 256;       // slice L2 remonté par le noyau

enum class VerdictResult : std::uint8_t { Allow = 0, Drop = 1, NoOpinion = 2, Reject = 3 };

struct InitMsg {
    std::uint32_t budget_ms = 50;
    std::uint64_t mem_limit = luau::Inspector::default_memory_limit;
    std::string bytecode;
};

struct ReadyMsg {
    bool ok = true;
    std::string err;
};

struct EventMsg {
    std::uint64_t req_id = 0;
    ir::Hook hook = ir::Hook::Ingress;
    std::uint32_t ip_len = 0;
    std::string iface;
    std::string rule;
    std::vector<std::uint8_t> frame;
};

struct VerdictMsg {
    std::uint64_t req_id = 0;
    VerdictResult result = VerdictResult::NoOpinion;
    std::string err;
};

// M4.2 : log applicatif émis par `fw.log(level, msg, fields)` dans le script
// Luau. `fields` = objet JSON sérialisé (champs structurés), vide si absent.
struct LogMsg {
    std::uint8_t level = 1; // 0=debug 1=info 2=warn 3=error (LogLevel)
    std::string msg;
    std::string fields;
};

// D6 : opération sur un set dynamique depuis Luau (`fw.set(name):add/remove/contains`).
// action : 1=add 2=remove 3=contains ; timeout_s : 0 = sans expiration (add seul).
struct SetOpMsg {
    std::uint64_t req_id = 0;
    std::uint8_t action = 1;
    std::string set;
    std::string elem;
    std::uint64_t timeout_s = 0;
};

// Réponse à un SetOpMsg : ok=1 si appliqué (pour contains : 1 = présent).
struct SetOpAck {
    std::uint64_t req_id = 0;
    std::uint8_t ok = 0;
    std::string err;
};

// Un message reçu : type + corps (sans l'en-tête).
struct RawMsg {
    MsgType type{};
    std::vector<std::uint8_t> body;
};

// Pourquoi une réception a échoué : Eof = pair fermé proprement (pas une erreur de protocole).
enum class RecvStatus : std::uint8_t { Eof, Timeout, Malformed, IoError };
struct RecvError {
    RecvStatus status;
    std::string message;
};

// Encodage : message complet (en-tête inclus). Erreur si un champ dépasse sa borne.
[[nodiscard]] std::expected<std::vector<std::uint8_t>, std::string> encode(const InitMsg&);
[[nodiscard]] std::expected<std::vector<std::uint8_t>, std::string> encode(const ReadyMsg&);
[[nodiscard]] std::expected<std::vector<std::uint8_t>, std::string> encode(const EventMsg&);
[[nodiscard]] std::expected<std::vector<std::uint8_t>, std::string> encode(const VerdictMsg&);
[[nodiscard]] std::expected<std::vector<std::uint8_t>, std::string> encode(const LogMsg&);
[[nodiscard]] std::expected<std::vector<std::uint8_t>, std::string> encode(const SetOpMsg&);
[[nodiscard]] std::expected<std::vector<std::uint8_t>, std::string> encode(const SetOpAck&);

// Décodage du corps (RawMsg::body) ; vérifie les tailles, rejette les octets en trop.
[[nodiscard]] std::expected<InitMsg, std::string> decode_init(std::span<const std::uint8_t> body);
[[nodiscard]] std::expected<ReadyMsg, std::string> decode_ready(std::span<const std::uint8_t> body);
[[nodiscard]] std::expected<EventMsg, std::string> decode_event(std::span<const std::uint8_t> body);
[[nodiscard]] std::expected<VerdictMsg, std::string> decode_verdict(std::span<const std::uint8_t> body);
[[nodiscard]] std::expected<LogMsg, std::string> decode_log(std::span<const std::uint8_t> body);
[[nodiscard]] std::expected<SetOpMsg, std::string> decode_setop(std::span<const std::uint8_t> body);
[[nodiscard]] std::expected<SetOpAck, std::string> decode_setop_ack(std::span<const std::uint8_t> body);

// Borne de longueur totale pour un type (0 si type inconnu).
[[nodiscard]] std::size_t max_size_of(MsgType t) noexcept;

// E/S sur socket SEQPACKET. `recv_msg` lit d'abord l'en-tête (MSG_PEEK), rejette
// toute longueur hors borne AVANT d'allouer, puis lit le message entier.
// timeout < 0 : attente illimitée.
[[nodiscard]] std::expected<void, std::string> send_msg(int fd, std::span<const std::uint8_t> msg);
[[nodiscard]] std::expected<RawMsg, RecvError> recv_msg(int fd, std::chrono::milliseconds timeout = std::chrono::milliseconds(-1));

// Conversion Verdict Luau -> protocole.
[[nodiscard]] VerdictMsg to_verdict_msg(std::uint64_t req_id, const luau::Verdict& v);

} // namespace fw::daemon
