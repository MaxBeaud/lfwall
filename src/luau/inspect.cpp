#include "luau/inspect.hpp"

#include "common/files.hpp"
#include "common/json.hpp"
#include "common/net.hpp"
#include "common/protocols.hpp"

#include <Luau/Ast.h>
#include <Luau/BytecodeBuilder.h>
#include <Luau/Compiler.h>
#include <Luau/Parser.h>
#include <lua.h>
#include <luacodegen.h>
#include <lualib.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <cmath>
#include <limits>
#include <stdexcept>
#include <cstdlib>
#include <cstring>
#include <format>
#include <fstream>
#include <map>
#include <sstream>

namespace fw::luau {

namespace {

constexpr std::array luau_keywords{
    "and", "break", "do", "else", "elseif", "end", "false", "for", "function", "if", "in",
    "local", "nil", "not", "or", "repeat", "return", "then", "true", "until", "while", "continue",
};

SourceLoc loc_of(const std::string& file, const Luau::Location& l) {
    return {file, static_cast<std::size_t>(l.begin.line) + 1, static_cast<std::size_t>(l.begin.column) + 1};
}

} // namespace

bool codegen_supported() noexcept {
    return luau_codegen_supported() != 0;
}

bool is_valid_identifier(std::string_view name) noexcept {
    if (name.empty() || !(std::isalpha(static_cast<unsigned char>(name[0])) || name[0] == '_'))
        return false;
    if (!std::ranges::all_of(name, [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; }))
        return false;
    return !std::ranges::contains(luau_keywords, name);
}

std::optional<Script> load_source(std::string_view source, const std::string& name, Diagnostics& d) {
    if (!codegen_supported()) {
        d.error({name, 0, 0}, Code::LuauCodegenUnsupported,
                "Luau CodeGen indisponible sur cette plateforme : pas de repli interprété (4.1)");
        return std::nullopt;
    }

    Luau::Allocator alloc;
    Luau::AstNameTable names(alloc);
    Luau::ParseOptions popts;
    popts.captureComments = true;
    const auto parsed = Luau::Parser::parse(source.data(), source.size(), names, alloc, popts);

    bool ok = true;
    for (const auto& e : parsed.errors) {
        d.error(loc_of(name, e.getLocation()), Code::LuauCompile, std::format("Luau : {}", e.getMessage()));
        ok = false;
    }
    const bool strict = std::ranges::any_of(parsed.hotcomments, [](const Luau::HotComment& h) {
        return h.header && h.content == "strict";
    });
    if (!strict) {
        d.error({name, 1, 1}, Code::LuauNotStrict, "le script Luau doit commencer par '--!strict' (4.1)");
        ok = false;
    }
    if (!ok)
        return std::nullopt;

    Script s{.path = name};
    for (const auto* stat : parsed.root->body) {
        if (const auto* f = stat->as<Luau::AstStatFunction>()) {
            if (const auto* g = f->name->as<Luau::AstExprGlobal>())
                s.functions.push_back({g->name.value, f->func->args.size, loc_of(name, f->location)});
        }
    }

    Luau::CompileOptions copts;
    copts.optimizationLevel = 2;
    copts.debugLevel = 1;
    Luau::BytecodeBuilder bcb;
    try {
        Luau::compileOrThrow(bcb, parsed, names, copts);
    } catch (const Luau::CompileError& e) {
        d.error(loc_of(name, e.getLocation()), Code::LuauCompile, std::format("Luau : {}", e.what()));
        return std::nullopt;
    }
    s.bytecode = bcb.getBytecode();
    return s;
}

std::optional<Script> load_script(const std::filesystem::path& path, Diagnostics& d, const bool confiance) {
    // S6 (CWE-367) : le script est contrôlé puis lu depuis le MÊME
    // descripteur — openat2(RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS) relatif au
    // répertoire résolu + fstat sur le fd ouvert. Plus aucune fenêtre
    // « stat puis relecture » : un lien symbolique ou un fichier substitué
    // entre le contrôle et la lecture est impossible par construction.
    auto t = open_trusted(path, confiance);
    if (!t) {
        d.error({path.string(), 0, 0}, Code::LuauScriptNotFound, std::format("script Luau illisible : {}", t.error()));
        return std::nullopt;
    }
    // Forge de bytecode : le reste (parse + vérif + compile) opère sur le
    // texte déjà lu — le fd ne survit pas à cette fonction.
    auto text = read_from_fd(t->fd.get());
    if (!text) {
        d.error({path.string(), 0, 0}, Code::LuauScriptNotFound, std::format("lecture impossible : {}", text.error()));
        return std::nullopt;
    }
    return load_source(*text, path.string(), d);
}

void bind(const ir::Config& cfg, const Script* script, Diagnostics& d) {
    // Fonctions attendues : nom → position de la règle (ou de la policy).
    std::map<std::string, SourceLoc> expected;
    for (const auto& c : cfg.chains) {
        for (const auto& r : c.rules) {
            if (r.verdict != ir::Verdict::Inspect)
                continue;
            if (!is_valid_identifier(r.name)) {
                auto fixed = r.name;
                std::ranges::replace_if(fixed, [](char ch) { return !std::isalnum(static_cast<unsigned char>(ch)) && ch != '_'; }, '_');
                d.error(r.loc, Code::LuauInvalidName,
                        std::format("le nom de la règle inspect « {} » doit être un identifiant Luau valide{}", r.name,
                                    r.auto_named ? " : nommez-la explicitement" : ""),
                        r.auto_named ? std::string() : did_you_mean(r.name, fixed));
                continue;
            }
            expected.try_emplace(r.name, r.loc);
        }
        if (c.policy.verdict == ir::Verdict::Inspect)
            expected.try_emplace(c.policy_function(), c.policy.loc);
    }

    std::map<std::string, const EntryPoint*> provided;
    if (script)
        for (const auto& f : script->functions)
            provided.try_emplace(f.name, &f);

    for (const auto& [name, loc] : expected) {
        const auto it = provided.find(name);
        if (it == provided.end()) {
            d.error(loc, Code::LuauMissingFunction,
                    script ? std::format("fonction Luau « {} » absente de {}", name, script->path)
                           : std::format("règle inspect « {} » sans script Luau (option --script)", name));
        } else if (it->second->params != 1) {
            d.error(it->second->loc, Code::LuauMissingFunction,
                    std::format("la fonction « {} » doit prendre un unique paramètre pkt", name));
        }
    }
    for (const auto& [name, f] : provided)
        if (!expected.contains(name))
            d.error(f->loc, Code::LuauOrphanFunction,
                    std::format("fonction globale « {} » sans règle inspect correspondante (liaison statique, 4.1) : "
                                "rendez-la 'local' si c'est un utilitaire",
                                name));
}

// ---------------------------------------------------------------------------
// Exécution

struct Inspector::State {
    std::chrono::milliseconds budget;
    std::chrono::steady_clock::time_point deadline;
    std::atomic<bool> cancelled = false;
    // Mémoire de la VM : le budget CPU borne le temps, pas l'allocation.
    std::size_t memory_used = 0;
    std::size_t memory_limit = 0;
    Inspector* owner = nullptr; // pour atteindre on_log depuis les closures C

    struct Close {
        void operator()(lua_State* L) const noexcept { lua_close(L); }
    };
    // Déclaré en dernier : fermé en premier, pendant que les compteurs
    // ci-dessus (utilisés par l'allocateur) sont encore en vie.
    std::unique_ptr<lua_State, Close> L; // état principal (libs en lecture seule)
    lua_State* T = nullptr;              // thread du script, ancré sur la pile de L
};

namespace {

void interrupt(lua_State* L, int gc) {
    if (gc >= 0)
        return;
    auto* s = static_cast<Inspector::State*>(lua_callbacks(L)->userdata);
    if (s->cancelled.load(std::memory_order_relaxed))
        luaL_error(L, "inspection annulée (rechargement)");
    if (std::chrono::steady_clock::now() > s->deadline)
        luaL_error(L, "budget CPU dépassé");
}

// --- M4.2 : fw.log(level, msg, fields) ------------------------------------------
// Sérialise une table Luau plate (clés string ; valeurs string|number|bool)
// en objet JSON. Toute autre valeur → erreur Luau (fail-closed, pas de log
// silencieusement tronqué).
json::Value table_value(lua_State* L, int idx);

json::Value table_to_json(lua_State* L, int idx) {
    json::Object o;
    lua_pushnil(L);
    while (lua_next(L, idx) != 0) {
        if (lua_type(L, -2) != LUA_TSTRING) {
            lua_pop(L, 2);
            luaL_error(L, "fw.log : clés de champs doivent être des chaînes");
        }
        const char* k = lua_tostring(L, -2);
        o.emplace_back(k, table_value(L, -1));
        lua_pop(L, 1); // valeur, garde la clé pour lua_next
    }
    return json::Value(std::move(o));
}

json::Value table_value(lua_State* L, int idx) {
    switch (lua_type(L, idx)) {
    case LUA_TSTRING: {
        size_t n = 0;
        const char* s = lua_tolstring(L, idx, &n);
        return json::Value(std::string(s, n));
    }
    case LUA_TNUMBER: {
        const double num = lua_tonumber(L, idx);
        if (!std::isfinite(num) || num < static_cast<double>(std::numeric_limits<std::int64_t>::min()) ||
            num >= static_cast<double>(std::numeric_limits<std::int64_t>::max()))
            luaL_error(L, "fw.log: numeric field value must be a finite int64");
        return json::Value(static_cast<std::int64_t>(num));
    }
    case LUA_TBOOLEAN:
        return json::Value(lua_toboolean(L, idx) != 0);
    default:
        luaL_error(L, "fw.log : valeurs de champs : chaîne, nombre ou booléen uniquement");
    }
}

// niveau : chaîne ("debug"|"info"|"warn"|"error") ou nombre 0..3 ; défaut info.
std::uint8_t parse_level(lua_State* L, int idx) {
    if (lua_type(L, idx) == LUA_TNUMBER) {
        const auto n = static_cast<int>(lua_tonumber(L, idx));
        if (n < 0 || n > 3)
            luaL_error(L, "fw.log : niveau numérique hors limites (0..3)");
        return static_cast<std::uint8_t>(n);
    }
    const char* s = lua_tostring(L, idx);
    if (!s)
        luaL_error(L, "fw.log : niveau attendu (chaîne ou nombre)");
    // Comparaison sur vue de chaîne : pas de strcmp (borne portée par la vue).
    const std::string_view level{s};
    if (level == "debug") return 0;
    if (level == "info") return 1;
    if (level == "warn") return 2;
    if (level == "error") return 3;
    luaL_error(L, "fw.log : niveau inconnu (debug|info|warn|error)");
}

int l_fw_log(lua_State* L) {
    const int n = lua_gettop(L);
    if (n < 2)
        luaL_error(L, "fw.log(level, msg, fields?) attendu");
    const std::uint8_t level = parse_level(L, 1);
    size_t mn = 0;
    const char* msg = luaL_checklstring(L, 2, &mn);
    std::string fields;
    if (n >= 3 && !lua_isnil(L, 3)) {
        if (lua_type(L, 3) != LUA_TTABLE)
            luaL_error(L, "fw.log : fields doit être une table");
        lua_pushvalue(L, 3); // copie pour lua_next (idx absolu)
        fields = table_to_json(L, lua_gettop(L)).dump();
        lua_pop(L, 1);
    }
    auto* s = static_cast<Inspector::State*>(lua_callbacks(L)->userdata);
    if (s && s->owner && s->owner->on_log)
        s->owner->on_log(level, std::string(msg, mn), std::move(fields));
    return 0;
}

// --- D6 : fw.set(name):add/remove/contains --------------------------------------
// Le nom du set est stocké dans le champ `_name` de la table retournée ;
// les méthodes recoivent (self, elem [, ttl]).

int set_op_call(lua_State* L, std::uint8_t action) {
    // TTL lu AVANT l'accès à self._name : le getfield empile un troisième
    // élément, et lua_gettop(L) >= 3 serait alors toujours vrai.
    std::uint64_t ttl = 0;
    if (action == 1 && lua_gettop(L) >= 3 && !lua_isnil(L, 3)) {
        if (lua_type(L, 3) != LUA_TNUMBER)
            luaL_error(L, "fw.set:add: TTL must be a number in seconds");
        const double raw_ttl = lua_tonumber(L, 3);
        constexpr double max_ttl_s = 10.0 * 365.0 * 24.0 * 3600.0; // 10 years, matching control.cpp
        if (!std::isfinite(raw_ttl) || raw_ttl < 0.0 || raw_ttl > max_ttl_s)
            luaL_error(L, "fw.set:add: TTL out of range (0..10 years)");
        ttl = static_cast<std::uint64_t>(raw_ttl);
    }
    lua_getfield(L, 1, "_name"); // self._name
    const char* name = lua_tostring(L, -1);
    if (!name)
        luaL_error(L, "fw.set : appel de méthode sans self");
    size_t en = 0;
    const char* elem = luaL_checklstring(L, 2, &en);
    auto* s = static_cast<Inspector::State*>(lua_callbacks(L)->userdata);
    if (!s || !s->owner || !s->owner->on_set_op)
        luaL_error(L, "fw.set : canal vers le démon indisponible");
    auto r = s->owner->on_set_op(name, action, std::string(elem, en), ttl);
    if (!r) {
        // API C de Luau : format littéral, arguments %s bornés par construction.
#pragma clang unsafe_buffer_usage begin
        luaL_error(L, "fw.set(%s) : %s", name, r.error().c_str());
#pragma clang unsafe_buffer_usage end
    }
    lua_pushboolean(L, *r ? 1 : 0);
    return 1;
}

int l_set_add(lua_State* L) { return set_op_call(L, 1); }
int l_set_remove(lua_State* L) { return set_op_call(L, 2); }
int l_set_contains(lua_State* L) { return set_op_call(L, 3); }

int l_fw_set(lua_State* L) {
    luaL_checkstring(L, 1); // nom du set
    lua_newtable(L);
    lua_pushvalue(L, 1);
    lua_setfield(L, -2, "_name");
    lua_pushcfunction(L, l_set_add, "add");
    lua_setfield(L, -2, "add");
    lua_pushcfunction(L, l_set_remove, "remove");
    lua_setfield(L, -2, "remove");
    lua_pushcfunction(L, l_set_contains, "contains");
    lua_setfield(L, -2, "contains");
    return 1;
}

// --- Construction de `pkt` (4.2) -----------------------------------------------

class Reader {
public:
    explicit Reader(std::span<const std::uint8_t> b) : b_(b) {}
    [[nodiscard]] bool has(std::size_t off, std::size_t n) const { return off + n <= b_.size(); }
    [[nodiscard]] std::uint8_t u8(std::size_t o) const { return b_[o]; }
    [[nodiscard]] std::uint16_t u16(std::size_t o) const { return static_cast<std::uint16_t>(b_[o] << 8 | b_[o + 1]); }
    [[nodiscard]] std::uint32_t u32(std::size_t o) const {
        return static_cast<std::uint32_t>(u16(o)) << 16 | u16(o + 2);
    }
    [[nodiscard]] std::span<const std::uint8_t> sub(std::size_t o, std::size_t n = std::dynamic_extent) const {
        return o >= b_.size() ? std::span<const std::uint8_t>{} : b_.subspan(o, std::min(n, b_.size() - o));
    }
    [[nodiscard]] std::size_t size() const { return b_.size(); }

private:
    std::span<const std::uint8_t> b_;
};

void set_str(lua_State* L, const char* k, std::string_view v) {
    lua_pushlstring(L, v.data(), v.size());
    lua_setfield(L, -2, k);
}
void set_num(lua_State* L, const char* k, double v) {
    lua_pushnumber(L, v);
    lua_setfield(L, -2, k);
}
void set_bool(lua_State* L, const char* k, bool v) {
    lua_pushboolean(L, v);
    lua_setfield(L, -2, k);
}
void set_buffer(lua_State* L, const char* k, std::span<const std::uint8_t> data) {
    void* p = lua_newbuffer(L, data.size());
    if (!data.empty()) {
        // Borne prouvée : le tampon Luau vient d'être alloué à data.size().
#pragma clang unsafe_buffer_usage begin
        std::memcpy(p, data.data(), data.size());
#pragma clang unsafe_buffer_usage end
    }
    lua_setfield(L, -2, k);
}

std::string mac(std::span<const std::uint8_t> m) {
    return std::format("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", m[0], m[1], m[2], m[3], m[4], m[5]);
}

std::string ip_text(std::span<const std::uint8_t> raw, bool v6) {
    net::IpAddr a{v6 ? net::Family::V6 : net::Family::V4, {}};
    std::ranges::copy(raw.first(v6 ? 16 : 4), a.bytes.begin());
    return a.to_string();
}

// Nom DNS en notation pointée (sans pointeurs de compression : question seule).
std::optional<std::string> dns_name(const Reader& r, std::size_t& off) {
    std::string out;
    while (r.has(off, 1)) {
        const auto len = r.u8(off++);
        if (len == 0)
            return out;
        if (len > 63 || !r.has(off, len))
            return std::nullopt;
        if (!out.empty())
            out += '.';
        for (std::size_t i = 0; i < len; ++i)
            out += static_cast<char>(r.u8(off + i));
        off += len;
    }
    return std::nullopt;
}

void push_dns(lua_State* L, const Reader& r) {
    if (!r.has(0, 12) || r.u16(4) == 0)
        return;
    std::size_t off = 12;
    const auto name = dns_name(r, off);
    if (!name || !r.has(off, 2))
        return;
    lua_createtable(L, 0, 3);
    set_str(L, "qname", *name);
    set_num(L, "qtype", r.u16(off));
    set_bool(L, "is_response", (r.u8(2) & 0x80) != 0);
    lua_setfield(L, -2, "dns");
}

// SNI d'un ClientHello TLS (best effort, slice tronqué toléré).
void push_tls(lua_State* L, const Reader& r) {
    if (!r.has(0, 6) || r.u8(0) != 0x16 || r.u8(5) != 0x01)
        return;
    lua_createtable(L, 0, 2);
    switch (r.u16(1)) {
    case 0x0301: set_str(L, "version", "1.0"); break;
    case 0x0302: set_str(L, "version", "1.1"); break;
    case 0x0303: set_str(L, "version", "1.2"); break;
    default: break;
    }
    std::size_t off = 5 + 4 + 2 + 32; // en-tête record, handshake, version, random
    if (r.has(off, 1)) off += 1 + r.u8(off);        // session id
    if (r.has(off, 2)) off += 2 + r.u16(off);       // cipher suites
    if (r.has(off, 1)) off += 1 + r.u8(off);        // compression
    if (r.has(off, 2)) {
        const auto end = std::min(off + 2 + r.u16(off), r.size());
        off += 2;
        while (off + 4 <= end) {
            const auto type = r.u16(off), len = r.u16(off + 2);
            off += 4;
            if (type == 0 && r.has(off, 5) && r.u8(off + 2) == 0) {
                const auto nlen = r.u16(off + 3);
                if (r.has(off + 5, nlen)) {
                    const auto s = r.sub(off + 5, nlen);
                    set_str(L, "sni", std::string_view(reinterpret_cast<const char*>(s.data()), s.size()));
                }
                break;
            }
            off += len;
        }
    }
    lua_setfield(L, -2, "tls");
}

void push_http(lua_State* L, std::span<const std::uint8_t> body) {
    const std::string_view s(reinterpret_cast<const char*>(body.data()), body.size());
    static constexpr std::array methods{"GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "};
    const auto m = std::ranges::find_if(methods, [&](std::string_view x) { return s.starts_with(x); });
    if (m == methods.end())
        return;
    lua_createtable(L, 0, 3);
    const std::string_view method(*m);
    set_str(L, "method", method.substr(0, method.size() - 1));
    const auto line_end = s.find("\r\n");
    const auto path_end = s.find(' ', method.size());
    if (path_end != std::string_view::npos && path_end < line_end)
        set_str(L, "path", s.substr(method.size(), path_end - method.size()));
    for (auto pos = line_end; pos != std::string_view::npos && pos + 2 < s.size();) {
        const auto next = s.find("\r\n", pos + 2);
        const auto line = s.substr(pos + 2, next == std::string_view::npos ? std::string_view::npos : next - pos - 2);
        if (line.size() > 5 && (line.starts_with("Host:") || line.starts_with("host:"))) {
            auto host = line.substr(5);
            host.remove_prefix(std::min(host.find_first_not_of(' '), host.size()));
            set_str(L, "host", host);
            break;
        }
        pos = next;
    }
    lua_setfield(L, -2, "http");
}

void push_packet(lua_State* L, const InspectEvent& ev) {
    const Reader r(ev.frame);
    lua_createtable(L, 0, 12);
    set_str(L, "hook", ir::to_string(ev.hook));
    set_str(L, "iface", ev.iface);
    set_num(L, "len", ev.ip_len);
    set_str(L, "rule", ev.rule);

    std::size_t l3 = 14;
    std::uint16_t ethertype = 0;
    if (r.has(0, 14)) {
        lua_createtable(L, 0, 4);
        set_str(L, "dst", mac(r.sub(0, 6)));
        set_str(L, "src", mac(r.sub(6, 6)));
        ethertype = r.u16(12);
        // Walk up to 2 VLAN tags (802.1Q / QinQ 802.1ad), matching XDP parse().
        for (int tag = 0; tag < 2 && (ethertype == 0x8100 || ethertype == 0x88A8); ++tag) {
            if (!r.has(l3, 4)) {
                ethertype = 0;
                break;
            }
            const auto vid = r.u16(l3) & 0x0FFFu;
            set_num(L, tag == 0 ? "vlan" : "cvlan", vid);
            ethertype = r.u16(l3 + 2);
            l3 += 4;
        }
        lua_setfield(L, -2, "eth");
    }

    std::size_t l4 = r.size();
    std::uint8_t proto = 0;
    bool v6 = false, frag = false;
    if (ethertype == 0x0800 && r.has(l3, 20)) {
        const auto ihl = (r.u8(l3) & 0x0Fu) * 4u;
        if (ihl >= 20u) {
            proto = r.u8(l3 + 9);
            frag = (r.u16(l3 + 6) & 0x3FFF) != 0;
            l4 = l3 + ihl;
        }
    } else if (ethertype == 0x86DD && r.has(l3, 40)) {
        v6 = true;
        std::uint8_t next = r.u8(l3 + 6);
        std::size_t off = l3 + 40;
        // Walk up to 6 IPv6 extension headers, matching XDP parse().
        for (int i = 0; i < 6; ++i) {
            if (next != 0 && next != 43 && next != 44 && next != 51 && next != 60)
                break;
            if (!r.has(off, 8)) {
                next = 0;
                off = r.size();
                break;
            }
            if (next == 44) { // IPPROTO_FRAGMENT
                const auto foff = r.u16(off + 2) & 0xFFF8u;
                next = r.u8(off);
                off += 8;
                if (foff != 0) {
                    frag = true;
                    break;
                }
                continue;
            }
            const std::size_t ext_len = next == 51 ? (static_cast<std::size_t>(r.u8(off + 1)) + 2u) * 4u
                                                   : (static_cast<std::size_t>(r.u8(off + 1)) + 1u) * 8u;
            next = r.u8(off);
            off += ext_len;
        }
        proto = next;
        l4 = off;
    }
    if (l4 != r.size() || proto) {
        lua_createtable(L, 0, 4);
        set_str(L, "src", ip_text(r.sub(l3 + (v6 ? 8 : 12)), v6));
        set_str(L, "dst", ip_text(r.sub(l3 + (v6 ? 24 : 16)), v6));
        if (const auto n = proto::name_of(proto))
            set_str(L, "proto", *n);
        else
            set_str(L, "proto", std::to_string(proto));
        set_bool(L, "frag", frag);
        lua_setfield(L, -2, "ip");
    }

    std::size_t payload = l4;
    std::uint16_t sport = 0, dport = 0;
    if (!frag && proto == 6 && r.has(l4, 20)) {
        sport = r.u16(l4);
        dport = r.u16(l4 + 2);
        static constexpr std::array flag_names{"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"};
        std::string flags;
        for (std::size_t i = 0; i < flag_names.size(); ++i)
            if (r.u8(l4 + 13) & (1u << i))
                flags += (flags.empty() ? "" : "|") + std::string(flag_names[i]);
        lua_createtable(L, 0, 5);
        set_num(L, "sport", sport);
        set_num(L, "dport", dport);
        set_str(L, "flags", flags);
        set_num(L, "seq", r.u32(l4 + 4));
        set_num(L, "ack", r.u32(l4 + 8));
        lua_setfield(L, -2, "tcp");
        const auto doff = (r.u8(l4 + 12) >> 4) * 4u;
        payload = l4 + (doff >= 20u ? doff : 20u);
    } else if (!frag && proto == 17 && r.has(l4, 8)) {
        sport = r.u16(l4);
        dport = r.u16(l4 + 2);
        lua_createtable(L, 0, 2);
        set_num(L, "sport", sport);
        set_num(L, "dport", dport);
        lua_setfield(L, -2, "udp");
        payload = l4 + 8;
    } else if (!frag && (proto == 1 || proto == 58) && r.has(l4, 4)) {
        lua_createtable(L, 0, 2);
        set_num(L, "typ", r.u8(l4));
        set_num(L, "code", r.u8(l4 + 1));
        lua_setfield(L, -2, "icmp");
        payload = l4 + 4;
    }

    const auto body = r.sub(payload);
    if (sport == 53 || dport == 53)
        push_dns(L, Reader(proto == 6 ? Reader(body).sub(2) : body)); // DNS/TCP : préfixe de longueur
    if (proto == 6) {
        push_tls(L, Reader(body));
        push_http(L, body);
    }
    set_buffer(L, "header", r.sub(0, std::min(payload, r.size())));
    set_buffer(L, "body", body);
}

} // namespace

// Allocateur plafonné : au-delà de la limite, refus → erreur « not enough
// memory » levée par Luau, traitée comme toute exception (pas d'avis).
void* Inspector::allocate(void* ud, void* ptr, std::size_t osize, std::size_t nsize) noexcept {
    auto* s = static_cast<State*>(ud);
    if (nsize == 0) {
        std::free(ptr);
        s->memory_used -= osize;
        return nullptr;
    }
    if (nsize > osize && s->memory_used + (nsize - osize) > s->memory_limit)
        return nullptr;
    void* p = std::realloc(ptr, nsize);
    if (p)
        s->memory_used = s->memory_used - osize + nsize;
    return p;
}

Inspector::Inspector(const Script& script, std::chrono::milliseconds budget, std::size_t memory_limit)
    : s_(std::make_unique<State>()) {
    s_->budget = budget;
    s_->memory_limit = memory_limit;
    s_->L.reset(lua_newstate(&Inspector::allocate, s_.get()));
    if (!s_->L)
        throw std::runtime_error("création de la VM Luau : mémoire insuffisante");
    lua_State* L = s_->L.get();
    luau_codegen_create(L);
    luaL_openlibs(L);
    // Table globale `fw` (4.3) : enregistrée AVANT luaL_sandbox (qui fige les
    // globales). M4.2 : fw.log(level, msg, fields?) — D6 ajoutera fw.set.
    lua_newtable(L);
    lua_pushcfunction(L, l_fw_log, "log");
    lua_setfield(L, -2, "log");
    lua_pushcfunction(L, l_fw_set, "set");
    lua_setfield(L, -2, "set");
    lua_setglobal(L, "fw");
    s_->owner = this;
    luaL_sandbox(L);
    lua_callbacks(L)->interrupt = interrupt;
    lua_callbacks(L)->userdata = s_.get();

    s_->T = lua_newthread(L);
    luaL_sandboxthread(s_->T);
    if (luau_load(s_->T, ("=" + script.path).c_str(), script.bytecode.data(), script.bytecode.size(), 0) != 0)
        throw std::runtime_error(std::format("chargement du bytecode : {}", lua_tostring(s_->T, -1)));
    luau_codegen_compile(s_->T, -1);
    s_->deadline = std::chrono::steady_clock::now() + budget;
    if (lua_pcall(s_->T, 0, 0, 0) != 0)
        throw std::runtime_error(std::format("exécution du chunk : {}", lua_tostring(s_->T, -1)));
}

Inspector::~Inspector() = default;

std::size_t Inspector::memory_used() const noexcept {
    return s_->memory_used;
}

void Inspector::cancel() noexcept {
    s_->cancelled.store(true, std::memory_order_relaxed);
}

Verdict Inspector::call(const InspectEvent& ev) {
    lua_State* T = s_->T;
    const int top = lua_gettop(T);
    lua_getglobal(T, ev.rule.c_str());
    if (!lua_isfunction(T, -1)) {
        lua_settop(T, top);
        return Verdict{std::nullopt, false, std::format("fonction « {} » introuvable", ev.rule)};
    }
    push_packet(T, ev);
    s_->cancelled.store(false, std::memory_order_relaxed);
    s_->deadline = std::chrono::steady_clock::now() + s_->budget;
    Verdict v;
    if (lua_pcall(T, 1, 1, 0) != 0) {
        v.error = lua_tostring(T, -1) ? lua_tostring(T, -1) : "erreur Luau";
    } else if (lua_isboolean(T, -1)) {
        v.drop = lua_toboolean(T, -1) != 0;
    } else if (lua_isstring(T, -1)) {
        // retour « "reject" » → verdict reject (10.1)
        const char* s = lua_tostring(T, -1);
        if (s && std::string_view{s} == "reject") {
            v.drop = true;
            v.reject = true;
        } else {
            v.error = std::format("retour chaîne « {} » : « reject » attendu, sinon booléen", s);
        }
    } else {
        v.error = std::format("retour non booléen ({}) : pas d'avis", luaL_typename(T, -1));
    }
    lua_settop(T, top);
    return v;
}

} // namespace fw::luau
