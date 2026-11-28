#pragma once

// AST syntaxique : la forme du fichier après parsing et `include`, avant
// expansion des macros et résolution des noms (sets, rulesets). Les
// identifiants restent non résolus : un même `IDENT` peut être un paramètre
// de macro ou un set, selon le scope d'expansion.

#include "common/diagnostic.hpp"
#include "common/net.hpp"
#include "ir/ir.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace fw::ast {

// Littéraux substituables par les paramètres de macro (3.4 `macro`).
struct Number { std::uint64_t value = 0; };
struct Range { std::uint64_t lo = 0, hi = 0; };
struct String { std::string value; };
struct CidrLit { net::Cidr value; };
struct DomainLit { std::string host; };
struct IdentRef { std::string name; };
struct AnyAddr {};

struct Arg {
    std::variant<Number, Range, String, CidrLit, IdentRef> value;
    SourceLoc loc;
};

using AddrSpec = std::variant<AnyAddr, CidrLit, DomainLit, IdentRef>;
using PortSpec = std::variant<Number, Range, IdentRef, std::vector<std::uint16_t>>;

struct MAddr { bool to = false; AddrSpec spec; };            // from / to
struct MProto { std::variant<Number, IdentRef> spec; };      // `tcp`, `proto 6`
struct MPort { bool source = false; PortSpec spec; };       // dport / sport / port
struct MVlan { bool cvlan = false; PortSpec spec; };         // vlan / cvlan (v7) ; id 0 = non taggé
struct MState { std::uint32_t mask = 0; };
struct MConns { ir::Rate rate; };
struct MLen { ir::LenRange range; };
struct MFlags { std::vector<std::string> names; };           // tcp flags : noms (« syn|ack »)
struct MIcmp { std::variant<Number, std::string> type; std::optional<std::uint64_t> code; };
struct MFrag {};                                             // fragment / not fragment

struct Term {
    std::variant<MAddr, MProto, MPort, MVlan, MState, MConns, MLen, MFlags, MIcmp, MFrag> m;
    bool negated = false;
    SourceLoc loc;
};

using Conj = std::vector<Term>;
using Expr = std::vector<Conj>; // OR de conjonctions : déjà en DNF (pas de parenthèses en v1)

struct Modifiers {
    ir::Modifiers value;
    bool any = false;        // clause `with` présente
    SourceLoc loc;           // position de la clause `with`
};

// --- Instructions de chaîne / corps de macro ---------------------------------

struct RuleStmt {
    std::optional<std::string> name;
    ir::Verdict verdict = ir::Verdict::Drop;
    Expr expr;
    Modifiers mods;
    SourceLoc loc;
    std::uint64_t seq = 0;
};

struct PolicyStmt {
    ir::Verdict verdict = ir::Verdict::Drop;
    Modifiers mods;
    SourceLoc loc;
};

struct UnruleStmt {
    std::string name;
    SourceLoc loc;
};

// NAT IPv4 (10.2) : clause de chaîne egress, SNAT seulement. `masquerade` et
// `snat to …` sont mutuellement exclusifs (validé par le semi).
struct MasqueradeStmt {
    SourceLoc loc;
};

struct SnatStmt {
    net::IpAddr ip;
    SourceLoc loc;
};

struct MacroUse {
    std::string name;
    std::vector<Arg> args;
    SourceLoc loc;
    std::uint64_t seq = 0;
};

using ChainStmt = std::variant<RuleStmt, PolicyStmt, UnruleStmt, MacroUse, MasqueradeStmt, SnatStmt>;

// --- Déclarations ----------------------------------------------------------------

struct SetElem {
    std::variant<CidrLit, DomainLit, Number, Range> value;
    SourceLoc loc;
};

struct SetDecl {
    std::string name;
    std::vector<SetElem> elems;
    bool dynamic = false;
    SourceLoc loc;
    std::uint64_t seq = 0;
};

struct MacroDecl {
    std::string name;
    std::vector<std::string> params;
    std::vector<ChainStmt> body;
    SourceLoc loc;
    std::uint64_t seq = 0;
};

struct Iface {
    std::string name;
    SourceLoc loc;
};

struct ChainDecl {
    std::optional<std::string> name; // nommée (`chain NAME hook { … }`) ou anonyme
    ir::Hook hook = ir::Hook::Ingress;
    std::vector<Iface> ifaces;       // vide = toutes les interfaces
    std::vector<ChainStmt> body;
    SourceLoc loc;
};

struct RouteStmt {
    std::optional<std::string> name;
    Expr expr;
    std::optional<net::IpAddr> gateway;
    std::optional<std::string> via;
    SourceLoc loc;
    std::uint64_t seq = 0;
};

struct UnrouteStmt {
    std::string name;
    SourceLoc loc;
};

struct Parent {
    std::string name;
    SourceLoc loc;
};

// `default drop|allow ;` — verdict des (ifindex, hook) sans chaîne (M3).
struct DefaultStmt {
    ir::Verdict verdict = ir::Verdict::Drop;
    SourceLoc loc;
};

// `ct timeouts { default 120s; tcp new 30s; ... }` (SPEC 10.4).
struct CtTimeoutsStmt {
    ir::CtTimeouts timeouts;
    SourceLoc loc;
};

struct Item;

// Module : ruleset (`items` = sets, macros, chaînes) ou routeset
// (`items` = routes, unroute) ; le placement est validé à la construction.
struct RulesetDecl {
    std::string name;
    std::vector<Parent> extends;
    std::vector<Item> items;
    SourceLoc loc;
};

struct RoutesetDecl {
    std::string name;
    std::vector<Iface> on;
    std::optional<std::string> via;
    std::vector<Parent> extends;
    std::vector<Item> items;
    SourceLoc loc;
};

struct Item
    : std::variant<SetDecl, MacroDecl, ChainDecl, RouteStmt, UnrouteStmt, DefaultStmt, CtTimeoutsStmt, RulesetDecl,
                   RoutesetDecl> {
    using variant::variant;
};

// Fichier d'entrée, includes déjà « splicés » (3.4 `include`).
struct File {
    std::string path;
    int version = 1;
    std::vector<Item> items;
};

} // namespace fw::ast
