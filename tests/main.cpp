// Tests lfwall : golden files (3.9 : premier test d'intégration du parser),
// diagnostics, round-trip IR, Luau.
//
// LFWALL_UPDATE_GOLDEN=1 réécrit les fichiers golden.

#include "common/files.hpp"
#include "common/sha256.hpp"
#include "compiler/maps.hpp"
#include "daemon/bpf_verify.hpp"
#include "daemon/control.hpp"
#include "daemon/dns_resolver.hpp"
#include "daemon/privileges.hpp"
#include "daemon/seccomp.hpp"
#include "daemon/slowpath.hpp"
#include "daemon/spawner.hpp"
#include "daemon/state.hpp"
#include "daemon/sysctl_audit.hpp"
#include "daemon/worker.hpp"
#include "frontend.hpp"
#include "luau/inspect.hpp"
#include "parser/parser.hpp"
#include "sema/resolver.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <print>
#include <set>
#include <source_location>
#include <span>
#include <sstream>
#include <vector>

#include <csignal>
#include <fcntl.h>
#include <pwd.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

namespace {

namespace fs = std::filesystem;
const fs::path data_dir = fs::path(LFWALL_TEST_DIR) / "data";
const fs::path golden_dir = fs::path(LFWALL_TEST_DIR) / "golden";

int failures = 0;

void expect(bool cond, std::string_view what, std::source_location loc = std::source_location::current()) {
    if (!cond) {
        ++failures;
        std::println(stderr, "  ÉCHEC {}:{} — {}", loc.file_name(), loc.line(), what);
    }
}

// Vue d'octets non signés sur une chaîne : la taille vient de la chaîne,
// jamais d'un couple pointeur/taille (cf. -Wunsafe-buffer-usage).
std::span<const std::uint8_t> as_bytes(std::string_view s) {
    return std::bit_cast<std::span<const std::uint8_t>>(std::as_bytes(std::span{s}));
}

std::string read(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

// Diagnostics d'un texte en mémoire, sans Luau.
fw::Diagnostics diags_of(std::string_view src, fw::sema::Options opts = {}) {
    auto p = fw::parser::parse_string(src, "t.fw");
    auto r = fw::sema::resolve(p.file, opts);
    p.diags.append(r.diags);
    return p.diags;
}

bool has(const fw::Diagnostics& d, fw::Code c) {
    return std::ranges::any_of(d.all(), [&](const auto& x) { return x.code == c; });
}

void dump(const fw::Diagnostics& d) {
    for (const auto& x : d.sorted())
        std::println(stderr, "      {}", x.format());
}

void expect_code(std::string_view src, fw::Code c, std::source_location loc = std::source_location::current()) {
    const auto d = diags_of(src);
    expect(has(d, c), std::format("code {} attendu", fw::code_label(c)), loc);
    if (!has(d, c))
        dump(d);
}

void golden(const std::string& name, const fs::path& file, fw::sema::Options opts) {
    // Chemins relatifs dans l'IR : le golden ne dépend pas de la machine.
    const auto cwd = fs::current_path();
    fs::current_path(file.parent_path());
    auto p = fw::parser::parse_file(file.filename());
    auto r = fw::sema::resolve(p.file, opts);
    fs::current_path(cwd);
    p.diags.append(r.diags);
    expect(!p.diags.has_errors(), name + " : aucune erreur attendue");
    if (p.diags.has_errors())
        dump(p.diags);

    const auto out = fw::ir::to_json(r.config).dump(true) + "\n";
    const auto path = golden_dir / (name + ".json");
    if (std::getenv("LFWALL_UPDATE_GOLDEN")) {
        fs::create_directories(golden_dir);
        std::ofstream(path, std::ios::binary) << out;
        std::println("  golden mis à jour : {}", path.string());
        return;
    }
    expect(fs::exists(path), "golden absent (LFWALL_UPDATE_GOLDEN=1) : " + path.string());
    expect(read(path) == out, name + " : IR différent du golden " + path.string());

    // Round-trip : le rollback redéploie l'IR stocké (3.4).
    const auto back = fw::ir::from_json(fw::ir::to_json(r.config));
    expect(back && fw::ir::to_json(*back).dump() == fw::ir::to_json(r.config).dump(), name + " : round-trip JSON");
}

// --- Cas ---------------------------------------------------------------------------

void test_golden() {
    golden("edge", data_dir / "edge.fw", {});
    golden("prod", data_dir / "prod.fw", {.root_ruleset = "prod"});
    golden("default", data_dir / "default.fw", {});
}

void test_inheritance() {
    auto p = fw::parser::parse_file(data_dir / "prod.fw");
    auto r = fw::sema::resolve(p.file, {.root_ruleset = "prod"});
    expect(r.config.chains.size() == 1, "une chaîne fusionnée");
    if (r.config.chains.empty())
        return;
    const auto& rules = r.config.chains[0].rules;
    std::vector<std::string> names;
    for (const auto& x : rules)
        names.push_back(x.name);
    expect(names == std::vector<std::string>{"vpn", "ssh", "estab"}, "enfant d'abord, puis base, sans 'http'");
    expect(r.config.chains[0].policy.verdict == fw::ir::Verdict::Drop, "policy héritée");
    expect(r.config.rulesets == std::vector<std::string>{"prod", "base"}, "linéarisation");

    // Diamant : l'ancêtre commun une seule fois, en dernier.
    auto d = fw::parser::parse_string(R"(
        ruleset base { ingress { policy drop; rule "b" allow tcp; } }
        ruleset a extends base { ingress { rule "a" allow udp; } }
        ruleset c extends base { ingress { rule "c" allow icmp; } }
        ruleset top extends a, c { ingress { rule "t" drop; } }
    )", "d.fw");
    auto rd = fw::sema::resolve(d.file, {.root_ruleset = "top"});
    expect(!rd.diags.has_errors(), "diamant valide");
    expect(rd.config.rulesets == std::vector<std::string>{"top", "a", "c", "base"}, "linéarisation du diamant");

    // Override tardif : le set de l'enfant s'applique aux règles héritées.
    auto o = fw::parser::parse_string(R"(
        ruleset base { set nets = { 10.0.0.0/8 }; ingress { policy drop; rule "r" allow from nets; } }
        ruleset prod extends base { set nets = { 192.168.0.0/16 }; }
    )", "o.fw");
    auto ro = fw::sema::resolve(o.file, {.root_ruleset = "prod"});
    const auto* s = ro.config.find_set("nets");
    expect(s && s->cidrs.size() == 1 && s->cidrs[0].to_string() == "192.168.0.0/16", "override enfant");
}

// Racines additionnelles (3.4, D18) : comme des parents ajoutés en fin de
// liste `extends` de la racine principale, dans l'ordre d'activation.
void test_extra_roots() {
    constexpr std::string_view src = R"(
        ingress { policy drop; rule "main" allow tcp port 22; }
        ruleset base { ingress { rule "b" allow udp; } }
        ruleset web extends base { set ports = { 80, 443 }; ingress { rule "web" allow tcp port ports; } }
        ruleset dns { ingress { rule "dns" allow udp port 53; } }
        ruleset loop extends root { }
        route "r" to 10.0.0.0/8 via "eth0";
        routeset vpn { route "v" to 10.9.0.0/16 via "tun0"; }
    )";
    auto p = fw::parser::parse_string(src, "x.fw");
    const auto rule_names = [](const fw::ir::Config& c) {
        std::vector<std::string> v;
        for (const auto& ch : c.chains)
            for (const auto& r : ch.rules)
                v.push_back(r.name);
        return v;
    };

    const auto none = fw::sema::resolve(p.file);
    expect(!none.diags.has_errors() && none.config.rulesets == std::vector<std::string>{"root"},
           "sans racine additionnelle : bibliothèques non compilées");

    const auto two = fw::sema::resolve(p.file, {.extra_rulesets = {"dns", "web"}});
    if (two.diags.has_errors())
        dump(two.diags);
    expect(two.config.rulesets == std::vector<std::string>{"root", "dns", "web", "base"},
           "racines additionnelles fusionnées dans l'ordre d'activation");
    expect(rule_names(two.config) == std::vector<std::string>{"main", "dns", "web", "b"},
           "règles : racine, puis racines additionnelles");
    expect(two.config.find_set("ports") != nullptr, "sets d'une racine additionnelle visibles");

    const auto swapped = fw::sema::resolve(p.file, {.extra_rulesets = {"web", "dns"}});
    expect(rule_names(swapped.config) == std::vector<std::string>{"main", "web", "b", "dns"},
           "l'ordre d'activation fixe l'ordre de fusion");

    // Déjà atteint (via `web`) : sans effet, pas de réordonnancement.
    const auto reached = fw::sema::resolve(p.file, {.extra_rulesets = {"web", "base"}});
    expect(!reached.diags.has_errors() && reached.config.rulesets == std::vector<std::string>{"root", "web", "base"},
           "racine déjà atteinte : idempotent");
    const auto self = fw::sema::resolve(p.file, {.extra_rulesets = {"root"}});
    expect(!self.diags.has_errors() && self.config.rulesets == std::vector<std::string>{"root"},
           "racine principale activée : sans effet");

    const auto missing = fw::sema::resolve(p.file, {.extra_rulesets = {"gone"}});
    expect(has(missing.diags, fw::Code::RootNotFound), "racine additionnelle introuvable = erreur");
    const auto cycle = fw::sema::resolve(p.file, {.extra_rulesets = {"loop"}});
    expect(has(cycle.diags, fw::Code::RulesetCycle), "racine additionnelle héritant de la racine = erreur");

    // Racine nommée : les racines additionnelles s'y greffent.
    const auto named = fw::sema::resolve(p.file, {.root_ruleset = "web", .extra_rulesets = {"dns"}});
    expect(named.config.rulesets == std::vector<std::string>{"web", "base", "dns"}, "racine nommée + additionnelle");

    // Routesets : même mécanisme.
    const auto rt = fw::sema::resolve(p.file, {.extra_routesets = {"vpn"}});
    expect(!rt.diags.has_errors() && rt.config.routesets == std::vector<std::string>{"root", "vpn"} &&
               rt.config.routes.size() == 2 && rt.config.routes[1].name == "v",
           "routeset additionnel");
}

void test_syntax_errors() {
    auto p = fw::parser::parse_file(data_dir / "errors" / "syntax.fw");
    using enum fw::Code;
    for (const auto c : {InvalidCidr, UnknownKeyword, ChainDuplicateIface, Syntax, InvalidDuration, InvalidState, InvalidRange})
        expect(has(p.diags, c), std::format("syntax.fw : {} attendu", fw::code_label(c)));
    // Récupération : les règles valides après les erreurs sont conservées.
    const auto* ch = p.file.items.size() >= 2 ? std::get_if<fw::ast::ChainDecl>(&p.file.items[1]) : nullptr;
    expect(ch && std::ranges::any_of(ch->body, [](const auto& s) {
               const auto* r = std::get_if<fw::ast::RuleStmt>(&s);
               return r && r->name == "g";
           }), "la règle « g » survit aux erreurs précédentes");
    expect(p.diags.error_count() >= 9, "au moins 9 diagnostics");

    using enum fw::Code;
    expect_code("ingress { policy drop; rule allow not (tcp or udp); }", NotOnMatcher);
    expect_code("version 2;", VersionNotSupported);
    expect_code("ingress { policy drop; } version 1;", MisplacedItem);
    expect_code("set allow = { 22 };", Syntax);
    expect_code("ruleset r { route \"x\" to any via \"eth0\"; }", MisplacedItem);
    expect_code("route \"x\" to any via \"eth0\" with log;", RouteForbiddenMatcher);
    expect_code("ingress { policy drop; rule allow tcp with ttl 5m, ttl 1m; }", ModifierInvalid);
    expect_code("ingress { policy drop; rule \"x\" allow tcp /* jamais fermé", Syntax);
    // Débordements : jamais de valeur silencieusement tronquée.
    expect_code("ingress { policy drop; rule allow icmp with limit 10/99999999999999999999m; }", InvalidRate);
    expect_code("ingress { policy drop; rule inspect tcp with ttl 9999999999999999h; }", InvalidDuration);
}

void test_semantic_errors() {
    using enum fw::Code;
    expect_code("ingress { policy drop; rule allow from nope; }", SetUnknown);
    // vlan (v7) : bornes 0..4094, set de nombres réutilisé, `none` = 0.
    expect_code("ingress { policy drop; rule allow vlan 5000; }", InvalidPort);
    expect_code("ingress { policy drop; rule allow cvlan 4096; }", InvalidPort);
    // `default` (M3) : placement, unicité, valeurs.
    expect_code("default inspect;", PolicyInspectNoLimit);
    expect_code("default drop; default drop;", PolicyDuplicate);
    expect_code("ruleset r { default drop; }", MisplacedItem);
    expect_code("routeset r { default drop; }", MisplacedItem);
    // `default reject` / `on-miss reject` : refus explicites. Le compilateur
    // les ramenait silencieusement à drop — pas de no-op silencieux (1.0).
    expect_code("default reject;", ModifierInvalid);
    expect_code("ingress { policy drop; rule \"x\" inspect tcp dport 22 with on-miss reject; }", ModifierInvalid);
    expect_code("ingress { policy drop; rule allow from nets; } set nets = { 10.0.0.0/8 };", SetDeclaredAfterUse);
    expect_code("set s = { 10.0.0.0/8, 22 };", SetIncoherent);
    expect_code("set p = { 22 }; ingress { policy drop; rule allow from p; }", SetKindMismatch);
    expect_code("ingress { policy drop; rule allow dport 22; }", PortWithoutProto);
    expect_code("ingress { policy drop; rule allow icmp dport 22; }", PortWithoutProto);
    expect_code("ingress { policy drop; rule allow not tcp and dport 22; }", PortWithoutProto);
    expect_code("ingress { policy drop; rule allow tcpx; }", InvalidProto);
    // reject (10.1) : verdict + modificateurs ; modificateur reject hors reject = erreur.
    expect_code("ingress { policy drop; rule allow tcp with tcp-reset; }", ModifierInvalid);
    {
        auto p = fw::parser::parse_string(
            "ingress { policy drop; rule \"t\" reject tcp dport 23 with icmp-admin-prohibited; }", "r.fw");
        auto r = fw::sema::resolve(p.file);
        expect(!r.diags.has_errors(), "reject valide");
        expect(r.config.chains.at(0).rules.at(0).verdict == fw::ir::Verdict::Reject &&
                   r.config.chains.at(0).rules.at(0).mods.reject_kind == fw::ir::RejectKind::IcmpAdminProhibited,
               "reject + reject_kind dans l'IR");
    }
    // vlan positif (v7) : scalaire, plage, set, none → présent dans l'IR.
    {
        auto p = fw::parser::parse_string(R"(
            set vids = { 10, 20 };
            ingress on "eth0" { policy drop;
                rule "a" allow vlan 10;
                rule "b" allow vlan 10..20;
                rule "c" allow cvlan vids;
                rule "d" allow vlan none;
            }
        )", "v.fw");
        auto r = fw::sema::resolve(p.file);
        expect(!r.diags.has_errors(), "vlan : config valide");
        const auto& rules = r.config.chains.at(0).rules;
        expect(rules.size() == 4 && rules[0].dnf.at(0).vlan.has_value() && rules[1].dnf.at(0).vlan.has_value() &&
                   rules[2].dnf.at(0).cvlan.has_value() && rules[3].dnf.at(0).vlan.has_value(),
               "vlan/cvlan présents dans l'IR");
    }
    expect_code("ingress { policy inspect; }", PolicyInspectNoLimit);
    expect_code("ingress { rule allow tcp; }", ChainNoPolicy);
    expect_code("ingress { policy drop; policy allow; }", PolicyDuplicate);
    expect_code("ingress on \"eth0\" { policy drop; } ingress on \"eth0\" { policy allow; }", ChainSiblingConflict);
    expect_code("ingress { policy drop; rule allow tcp and udp; }", DuplicateMatcher);
    expect_code("ingress { policy drop; rule allow tcp with ttl 1m; }", ModifierInvalid);
    expect_code("macro m(a) { rule allow from a; } ingress { policy drop; m(); }", MacroArity);
    expect_code("macro m() { m(); } ingress { policy drop; m(); }", MacroRecursion);
    expect_code("set n = { 10.0.0.0/8 }; macro m() { rule allow from n; } ingress { policy drop; m(); }", MacroFreeReference);
    expect_code("ingress { policy drop; m(); } macro m() { rule allow tcp; }", MacroDeclaredAfterUse);
    expect_code("ingress { policy drop; nope(); }", MacroUnknown);
    expect_code("macro m(p) { rule allow tcp dport p; } ingress { policy drop; m(\"x\"); }", MacroBadArgument);
    expect_code("ruleset a extends zz {}", RulesetUnknown);
    expect_code("route \"x\" to any;", RouteNoVia);
    expect_code("route \"x\" tcp conns 10/s via \"eth0\";", RouteForbiddenMatcher);
    expect_code("ruleset root {}", ReservedName);
    expect_code("set a = {}; set a = {};", DuplicateIdentifier);

    auto cyc = fw::parser::parse_string("ruleset a extends b {} ruleset b extends a {}", "c.fw");
    expect(has(fw::sema::resolve(cyc.file, {.root_ruleset = "a"}).diags, RulesetCycle), "cycle d'extends");

    auto unr = fw::parser::parse_string(R"(
        ruleset base { ingress { policy drop; rule "a" allow tcp; } }
        ruleset p extends base { ingress { unrule "zz"; } }
    )", "u.fw");
    expect(has(fw::sema::resolve(unr.file, {.root_ruleset = "p"}).diags, UnruleNoTarget), "unrule sans cible");

    auto div = fw::parser::parse_string(R"(
        ruleset a { ingress { policy drop; } }
        ruleset b { ingress { policy allow; } }
        ruleset c extends a, b {}
    )", "p.fw");
    expect(has(fw::sema::resolve(div.file, {.root_ruleset = "c"}).diags, PolicyConflict), "policies divergentes");

    auto conflict = fw::parser::parse_string(R"(
        ruleset a { set s = { 1 }; }
        ruleset b { set s = { 2 }; }
        ruleset c extends a, b { ingress { policy drop; } }
    )", "s.fw");
    expect(has(fw::sema::resolve(conflict.file, {.root_ruleset = "c"}).diags, RulesetConflict), "conflit de sets");

    auto root = fw::parser::parse_string("ingress { policy drop; }", "r.fw");
    expect(has(fw::sema::resolve(root.file, {.root_ruleset = "prdo"}).diags, RootNotFound), "--root introuvable");

    expect(has(diags_of("ingress { policy drop; rule tcp conns 10/s drop; }"), Syntax), "verdict avant le matcher");
    expect(has(diags_of("ingress { policy drop; rule drop tcp conns 10/s; }", {.flows_available = false}), ConnsUnavailable),
           "conns sans tables de flows");

    std::string big = "ingress { policy drop; rule allow tcp";
    for (int i = 0; i < 64; ++i)
        big += " or udp";
    big += "; }";
    expect_code(big, DnfOverflow);
}

void test_warnings() {
    using enum fw::Code;
    const auto d = diags_of(R"(
        default allow;
        set empty = {};
        ingress {
            policy drop with log;
            rule "all" drop;
            rule "after" allow tcp;
            rule "dup" allow udp;
            rule "dup" allow icmp with limit 5/s;
            rule "i" inspect tcp with on-miss allow;
            rule "e" drop from empty;
        }
    )");
    for (const auto c : {WarnUnreachable, WarnPolicyLogNoLimit, WarnDuplicateRuleName, WarnLimitOnIngressAllow,
                         WarnInspectNoLimit, WarnOnMissAllow, WarnEmptySet})
        expect(has(d, c), std::format("avertissement {} attendu", fw::code_label(c)));
    expect(!d.has_errors(), "avertissements seulement (default allow : fail-open signalé)");
    // Le `default` du fichier est bien porté par l'IR (round-trip via golden déjà fait).
}

void test_macros() {
    auto p = fw::parser::parse_string(R"(
        set web = { 80, 443 };
        macro svc(proto_, ports) { rule allow proto_ dport ports; }
        macro both(ports) { svc(tcp, ports); svc(udp, ports); }
        ingress { policy drop; both(web); }
    )", "m.fw");
    auto r = fw::sema::resolve(p.file);
    expect(!r.diags.has_errors(), "macros imbriquées valides");
    if (r.diags.has_errors())
        dump(r.diags);
    expect(!r.config.chains.empty() && r.config.chains[0].rules.size() == 2, "deux règles générées");
    if (!r.config.chains.empty() && r.config.chains[0].rules.size() == 2) {
        const auto& r0 = r.config.chains[0].rules[0];
        expect(r0.auto_named && r0.name == "root.ingress#1", "nom auto-généré déterministe");
        expect(r0.loc.line == 5, "position = usage de la macro");
    }
}

void test_luau() {
    if (!fw::luau::codegen_supported()) {
        std::println("  (Luau CodeGen non supporté : tests Luau ignorés)");
        return;
    }
    fw::Diagnostics d;
    expect(!fw::luau::load_source("function f(pkt) return true end", "a.luau", d), "--!strict exigé");
    expect(has(d, fw::Code::LuauNotStrict), "LuauNotStrict");

    auto cfg_p = fw::parser::parse_string(R"(
        ingress { policy inspect with limit 10/s; rule "bf_ssh" inspect tcp dport 22 with limit 100/s; rule "bad-name" inspect udp with limit 1/s; }
    )", "l.fw");
    auto cfg = fw::sema::resolve(cfg_p.file).config;

    fw::Diagnostics d2;
    const auto script = fw::luau::load_source(R"(--!strict
function bf_ssh(pkt)
    if pkt.tcp and pkt.tcp.flags == "SYN" and pkt.ip.src:sub(1, 4) ~= "10.0" then
        return true
    end
    return false
end
function orphan(pkt) return nil end
function policy_ingress(pkt) while true do end end
local function helper() end
)", "s.luau", d2);
    expect(script.has_value(), "script valide");
    if (!script) {
        dump(d2);
        return;
    }
    fw::luau::bind(cfg, &*script, d2);
    expect(has(d2, fw::Code::LuauInvalidName), "nom inspect avec '-' refusé");
    expect(has(d2, fw::Code::LuauOrphanFunction), "fonction orpheline refusée");
    expect(!std::ranges::any_of(d2.all(), [](const auto& x) {
        return x.code == fw::Code::LuauMissingFunction && x.message.contains("bf_ssh");
    }), "bf_ssh liée");

    // Trame Ethernet + IPv4 + TCP SYN 203.0.113.7:51514 → 10.0.0.5:22.
    std::vector<std::uint8_t> frame{
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00,
        0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 203, 0, 113, 7, 10, 0, 0, 5,
        0xC9, 0x3A, 0, 22, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xFF, 0xFF, 0, 0, 0, 0,
    };
    fw::luau::Inspector vm(*script, std::chrono::milliseconds(50));
    const auto v = vm.call({.iface = "eth0", .rule = "bf_ssh", .frame = frame, .ip_len = 40});
    expect(v.drop == true, std::format("SYN externe → drop (erreur : {})", v.error));

    const auto t = vm.call({.iface = "eth0", .rule = "policy_ingress", .frame = frame, .ip_len = 40});
    expect(!t.drop && t.error.contains("budget"), "boucle infinie interrompue par le budget CPU");

    const auto n = vm.call({.iface = "eth0", .rule = "orphan", .frame = frame, .ip_len = 40});
    expect(!n.drop && !n.error.empty(), "retour nil = pas d'avis");

    // Mémoire plafonnée : une allocation sans fin échoue bien avant le budget CPU.
    fw::Diagnostics d3;
    const auto hog = fw::luau::load_source(R"(--!strict
function hog(pkt)
    local t = {}
    for i = 1, 1e9 do t[i] = buffer.create(4096) end
    return false
end
)", "hog.luau", d3);
    expect(hog.has_value(), "script hog compilé");
    if (hog) {
        fw::luau::Inspector big(*hog, std::chrono::milliseconds(5000), 8u << 20);
        const auto t0 = std::chrono::steady_clock::now();
        const auto m = big.call({.iface = "eth0", .rule = "hog", .frame = frame, .ip_len = 40});
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        expect(!m.drop && m.error.contains("memory"), std::format("plafond mémoire → pas d'avis (erreur : {})", m.error));
        expect(ms < 2000, std::format("arrêté par la mémoire, pas par le budget ({} ms)", ms));
        expect(big.memory_used() <= (8u << 20), "mémoire sous le plafond après l'appel");
        // La VM reste utilisable après l'échec.
        const auto again = big.call({.iface = "eth0", .rule = "hog", .frame = frame, .ip_len = 40});
        expect(!again.drop, "VM réutilisable après un dépassement mémoire");
    }

    // CodeGen RÉEL (4.1) : une boucle chaude, budget serré. Le code natif
    // termine 1e6 itérations en ≪ 40 ms ; une exécution INTERPRÉTÉE (repli
    // silencieux de luau) dépasserait le budget → interrupt → « budget ».
    // Le test échoue si le CodeGen ne compile pas : « toujours correct,
    // juste plus lent » n'est pas un état accepté.
    fw::Diagnostics d4;
    const auto hot = fw::luau::load_source(R"(--!strict
function hot(pkt)
    local x = 0.0
    for i = 1, 400000 do
        x += (i % 7) * 1.5 - 3.25
    end
    return x ~= 0
end
)", "hot.luau", d4);
    expect(hot.has_value(), "script de charge compilé");
    if (hot) {
        fw::luau::Inspector vm(*hot, std::chrono::milliseconds(40));
        const auto t0 = std::chrono::steady_clock::now();
        const auto h = vm.call({.iface = "eth0", .rule = "hot", .frame = frame, .ip_len = 40});
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        expect(h.drop == true, std::format("boucle chaude exécutée sans dépasser le budget (erreur : {})", h.error));
        std::println("  [mesure] 400k itérations hot-loop : {} ms (limite 40)", ms);
        expect(ms < 40, std::format("400k itérations en {} ms : natif, pas interprété (limite 40)", ms));
    }
}

// Un worker root aux capacités réduites (sans CAP_DAC_*) et un worker « nobody »
// ne peuvent pas traverser le home du développeur (700) pour exécuter
// build/lfwall-inspect. On copie le binaire sous /tmp (traversable par tous ; ses
// .so sont dans /usr, aucun RPATH vers build/). En production il vit dans un chemin
// système : contournement propre aux tests. remove_all à la destruction.
struct StagedBin {
    std::filesystem::path dir, path;
    StagedBin() {
        static int n = 0;
        std::error_code ec;
        dir = std::filesystem::temp_directory_path() / std::format("lfwall-insp-{}-{}", ::getpid(), n++);
        std::filesystem::create_directories(dir, ec);
        std::filesystem::permissions(dir,
                                     std::filesystem::perms::owner_all | std::filesystem::perms::group_exec |
                                         std::filesystem::perms::others_exec,
                                     ec);
        path = dir / "lfwall-inspect";
        std::filesystem::copy_file(LFWALL_INSPECT_BIN, path, std::filesystem::copy_options::overwrite_existing, ec);
        std::filesystem::permissions(path,
                                     std::filesystem::perms::owner_all | std::filesystem::perms::group_read |
                                         std::filesystem::perms::group_exec | std::filesystem::perms::others_read |
                                         std::filesystem::perms::others_exec,
                                     ec);
    }
    StagedBin(const StagedBin&) = delete;
    ~StagedBin() {
        std::error_code e;
        std::filesystem::remove_all(dir, e);
    }
};

void test_inspect_worker() {
    using namespace fw::daemon;
    if (!fw::luau::codegen_supported()) {
        std::println("  (Luau CodeGen non supporté : test du worker ignoré)");
        return;
    }
    fw::Diagnostics d;
    const auto script = fw::luau::load_source(R"(--!strict
function drop(pkt) return true end
function allow(pkt) return false end
function abstain(pkt) return nil end
)", "w.luau", d);
    expect(script.has_value(), "script du worker compilé");
    if (!script) {
        dump(d);
        return;
    }

    StagedBin sb;
    auto spawner = Spawner::start(sb.path.string());
    expect(spawner.has_value(), spawner ? "" : "Spawner::start : " + spawner.error());
    if (!spawner)
        return;
    auto w = spawner->spawn(*script);
    expect(w.has_value(), w ? "" : "Spawner::spawn : " + w.error());
    if (!w)
        return;

    // Ethernet + IPv4 (20 o, proto 6) + TCP (20 o) = 54 o.
    const std::vector<std::uint8_t> frame{
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00,
        0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 203, 0, 113, 7, 10, 0, 0, 5,
        0xC9, 0x3A, 0, 22, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xFF, 0xFF, 0, 0, 0, 0,
    };
    const auto ask = [&](std::uint64_t id, std::string rule, fw::ir::Hook hook = fw::ir::Hook::Ingress) {
        return w->inspect({.req_id = id, .hook = hook, .ip_len = 40, .iface = "eth0", .rule = std::move(rule), .frame = frame});
    };
    struct Case { std::uint64_t id; const char* rule; VerdictResult want; };
    for (const auto& c : {Case{0x1122334455667788ull, "drop", VerdictResult::Drop},
                          Case{2, "allow", VerdictResult::Allow},
                          Case{3, "abstain", VerdictResult::NoOpinion}}) {
        const auto v = ask(c.id, c.rule);
        expect(v.has_value(), v ? "" : c.rule + std::string(" : ") + v.error());
        if (!v)
            continue;
        expect(v->req_id == c.id, std::format("{} : req_id conservé", c.rule));
        expect(v->result == c.want, std::format("{} : verdict", c.rule));
        expect((c.want == VerdictResult::NoOpinion) == !v->err.empty(), std::format("{} : erreur ssi pas d'avis", c.rule));
    }
    const auto eg = ask(4, "drop", fw::ir::Hook::Egress);
    expect(eg && eg->result == VerdictResult::Drop, "hook egress transporté");
    const auto unknown = ask(5, "inconnue");
    expect(unknown && unknown->result == VerdictResult::NoOpinion && !unknown->err.empty(), "fonction absente = pas d'avis");

    // Codec : trame trop longue refusée à l'encodage, message tronqué refusé au décodage.
    expect(!encode(EventMsg{.rule = "x", .frame = std::vector<std::uint8_t>(257)}), "trame > 256 o refusée");
    const auto enc = encode(EventMsg{.req_id = 9, .rule = "r", .frame = frame});
    expect(enc && !decode_event(std::span(*enc).subspan(header_size, enc->size() - header_size - 1)), "EVENT tronqué refusé");

    // Un message mal formé fait sortir le worker (code non nul) ; le parent le voit en EOF.
    std::vector<std::uint8_t> bad(header_size);
    bad[0] = 0xFF; bad[1] = 0xFF; bad[2] = 0xFF; bad[3] = 0x7F; // longueur énorme
    bad[4] = static_cast<std::uint8_t>(MsgType::Event);
    expect(send_msg(w->fd(), bad).has_value(), "envoi du message oversize");
    const auto after = recv_msg(w->fd(), std::chrono::milliseconds(2000));
    expect(!after && after.error().status == RecvStatus::Eof,
           after ? "réponse inattendue" : "worker sorti sur message oversize : " + after.error().message);
    // Le spawner (père) récolte le worker ; lfwalld n'en voit que l'EOF ci-dessus.

    // Destruction d'un Worker : le spawner tue et récolte ; un frère n'est pas perturbé.
    auto a = spawner->spawn(*script);
    auto b = spawner->spawn(*script);
    expect(a && b, "deux workers lancés par le même spawner");
    if (a && b) {
        expect(a->handle() != b->handle(), "poignées distinctes");
        const auto ping = [&](Worker& x) {
            return x.inspect({.req_id = 7, .iface = "eth0", .rule = "drop", .frame = frame});
        };
        expect(ping(*a) && ping(*b), "les deux workers répondent");
        const int afd = a->fd();
        spawner->kill(a->handle());
        // La mort de a se voit en EOF sur sa socket.
        const auto dead = recv_msg(afd, std::chrono::milliseconds(5000));
        expect(!dead && dead.error().status == RecvStatus::Eof, "kill par poignée : le worker visé meurt");
        const auto still = ping(*b);
        expect(still && still->result == VerdictResult::Drop, "le frère répond toujours après le kill");
        // Détruire b : sa socket se ferme et le spawner le tue ; un nouveau spawn reste possible.
        { auto gone = std::move(*b); }
        auto c = spawner->spawn(*script);
        expect(c.has_value(), "le spawner sert encore après récoltes");
        const auto cv = c ? c->inspect({.req_id = 8, .iface = "eth0", .rule = "allow", .frame = frame})
                          : std::unexpected(std::string("pas de worker"));
        expect(cv && cv->result == VerdictResult::Allow, "worker issu du spawn suivant opérationnel");
    }
}

// Worker réellement non privilégié (setuid vers « nobody »). Exige root.
void test_worker_nonprivilegie() {
    using namespace fw::daemon;
    if (::geteuid() != 0) {
        std::println("  (ignoré : root requis)");
        return;
    }
    if (!fw::luau::codegen_supported()) {
        std::println("  (Luau CodeGen non supporté : test ignoré)");
        return;
    }
    const passwd* pw = ::getpwnam("nobody");
    expect(pw != nullptr, "utilisateur nobody présent");
    if (!pw)
        return;
    fw::Diagnostics d;
    const auto script = fw::luau::load_source(R"(--!strict
function drop(pkt) return true end
)", "w.luau", d);
    expect(script.has_value(), "script compilé");
    if (!script)
        return;

    StagedBin sb;
    auto spawner = Spawner::start(sb.path.string(), "nobody");
    expect(spawner.has_value(), spawner ? "" : "Spawner::start : " + spawner.error());
    if (!spawner)
        return;
    auto w = spawner->spawn(*script);
    expect(w.has_value(), w ? "" : "Spawner::spawn : " + w.error());
    if (!w)
        return;

    const std::vector<std::uint8_t> frame{
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00,
        0x45, 0, 0, 40, 0, 0, 0x40, 0, 64, 6, 0, 0, 203, 0, 113, 7, 10, 0, 0, 5,
        0xC9, 0x3A, 0, 22, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xFF, 0xFF, 0, 0, 0, 0,
    };
    const auto v = w->inspect({.req_id = 1, .iface = "eth0", .rule = "drop", .frame = frame});
    expect(v && v->result == VerdictResult::Drop, "verdict à travers la frontière de privilèges");

    // Cherche le worker (comm « lfwall-inspect », unique) dans /proc.
    bool found = false;
    for (const auto& e : std::filesystem::directory_iterator("/proc")) {
        const auto name = e.path().filename().string();
        if (name.empty() || !std::isdigit(static_cast<unsigned char>(name[0])))
            continue;
        std::ifstream st(e.path() / "status");
        std::string line, comm, uid, capeff;
        while (std::getline(st, line)) {
            if (line.starts_with("Name:"))
                comm = line.substr(5);
            else if (line.starts_with("Uid:"))
                uid = line.substr(4);
            else if (line.starts_with("CapEff:"))
                capeff = line.substr(7);
        }
        if (comm.find("lfwall-inspect") == std::string::npos)
            continue;
        found = true;
        std::istringstream us(uid);
        unsigned long real = ~0ul, eff = ~0ul;
        us >> real >> eff;
        expect(real == pw->pw_uid && eff == pw->pw_uid, std::format("worker : uid réel/effectif = nobody ({})", pw->pw_uid));
        expect(capeff.find_first_not_of(" \t0") == std::string::npos && !capeff.empty(), "worker : CapEff nul");
    }
    expect(found, "processus lfwall-inspect trouvé dans /proc");

    const int fd = w->fd();
    spawner->kill(w->handle());
    const auto dead = recv_msg(fd, std::chrono::milliseconds(5000));
    expect(!dead && dead.error().status == RecvStatus::Eof, "worker tué : EOF sur sa socket");
}

// Slow path (étape 4) : logique pure buildable/évaluable sans noyau.
void test_slowpath() {
    using namespace fw::daemon;
    using namespace std::chrono_literals;

    // Clé de flow construite depuis les champs de l'événement (telle que vue
    // plus le site d'attachement : S1 — cache de verdicts par (ifindex, hook)).
    lfw_event ev{};
    ev.family = 4;
    ev.proto = 6;
    ev.sport = 0xC93A;
    ev.dport = 22;
    const std::uint8_t src[4] = {203, 0, 113, 7};
    const std::uint8_t dst[4] = {10, 0, 0, 5};
    std::ranges::copy(src, ev.src);
    std::ranges::copy(dst, ev.dst);
    ev.ifindex = 7;
    ev.hook = LFW_EGRESS;
    // Comparaison bit à bit de deux clés (aucun memcmp : vues bornées).
    const auto same_bytes = [](const auto& a, const auto& b) {
        return std::bit_cast<std::array<std::byte, sizeof a>>(a) == std::bit_cast<std::array<std::byte, sizeof b>>(b);
    };
    const auto key = flow_key_from_event(ev);
    expect(key.flow.family == 4 && key.flow.proto == 6 && key.flow.sport == 0xC93A && key.flow.dport == 22,
           "clé : 5-tuple");
    expect(std::ranges::equal(std::span{key.flow.src}.first(4), src) &&
               std::ranges::equal(std::span{key.flow.dst}.first(4), dst),
           "clé : adresses");
    expect(key.flow._pad == 0, "clé : bourrage nul (clé canonique bit à bit)");
    expect(key.ifindex == 7 && key.hook == LFW_EGRESS, "clé : site d'attachement porté (ifindex, hook)");
    expect(key._pad[0] == 0 && key._pad[1] == 0 && key._pad[2] == 0,
           "clé : bourrage nul (comparaison noyau/démon bit à bit)");

    // S1 : deux événements identiques sur des sites d'attachement différents
    // produisent des clés distinctes — un verdict n'est jamais partagé.
    lfw_event ev2 = ev;
    ev2.ifindex = 9;
    const auto key2 = flow_key_from_event(ev2);
    expect(!same_bytes(key, key2), "S1 : ifindex distingue deux clés de verdict");
    lfw_event ev3 = ev;
    ev3.hook = LFW_INGRESS;
    const auto key3 = flow_key_from_event(ev3);
    expect(!same_bytes(key, key3), "S1 : hook distingue deux clés de verdict");

    // S8 : dérivation de la clé GCRA des `fw.log` — espace de clés distinct
    // (bit 31) de celui des événements noyau, aucune collision possible.
    expect(fwlog_gcra_key(0) == 0x8000'0000u, "fw.log : log hors inspection → clé repli (bit 31)");
    expect(fwlog_gcra_key(7) == 0x8000'0007u, "fw.log : clé = rule_id | 0x8000'0000");
    expect(fwlog_gcra_key(0x7FFF'FFFFu) == 0xFFFF'FFFFu, "fw.log : borne haute (bit 31 posé, rule_id intact)");

    // Snapshot depuis l'état persistant.
    const auto tmp = std::filesystem::temp_directory_path() / std::format("lfwall-snap-{}", ::getpid());
    std::error_code ec;
    std::filesystem::remove_all(tmp, ec);
    Store store(tmp);

    std::string warn;
    const auto empty = build_snapshot(7, store, warn);
    expect(empty.has_value(), empty ? "" : std::string("snapshot sans état : ") + empty.error());
    if (empty)
        expect((*empty)->epoch == 7 && (*empty)->rules.empty() && !(*empty)->script,
               "snapshot sans révision : vide, sans erreur");

    fw::ir::Config cfg;
    fw::ir::Chain c;
    c.name = "ingress";
    c.named = true;
    c.hook = fw::ir::Hook::Ingress; // iface vide = toutes : ifindex 0
    c.policy.verdict = fw::ir::Verdict::Drop;
    c.policy.ruleset = "prod";
    fw::ir::Rule r;
    r.id = 7;
    r.name = "bf_ssh";
    r.ruleset = "prod";
    r.verdict = fw::ir::Verdict::Inspect;
    r.mods.ttl_s = 5;
    c.rules.push_back(r);
    cfg.chains.push_back(c);

    const auto rev = store.add(LoadRequest{}, cfg);
    expect(rev.has_value(), rev ? "" : std::string("révision enregistrée : ") + rev.error());
    if (!rev)
        return;
    State st;
    st.active = rev->number;
    st.slots = {rev->number, 0};
    expect(store.save(st).has_value(), "état actif sauvegardé");

    warn.clear();
    const auto snap = build_snapshot(9, store, warn);
    expect(snap.has_value(), snap ? "" : std::string("snapshot : ") + snap.error());
    if (!snap)
        return;
    expect(warn.empty(), "snapshot sans script demandé : pas d'avertissement");
    expect((*snap)->epoch == 9, "snapshot : époque portée");
    expect((*snap)->active_revision == rev->number, "snapshot : révision active portée");
    expect((*snap)->generation == 0, "snapshot : génération de l'état portée");
    const auto& rules = (*snap)->rules;
    expect(rules.size() == 1 && rules.at(7).name == "bf_ssh", "snapshot : nom de règle");
    expect(rules.at(7).ttl_s == 5, "snapshot : TTL de la règle");
    // SPEC 7.3 : le ruleset d'origine accompagne le nom (filtre monitor --ruleset).
    expect(rules.at(7).ruleset == "prod", "snapshot : ruleset d'origine de la règle");
    const auto& chains = (*snap)->chains;
    expect(chains.size() == 1, "snapshot : une chaîne");
    const auto& ci = chains.begin()->second;
    expect(ci.policy_verdict == LFW_DROP, "snapshot : policy drop");
    expect(ci.policy_function.empty(), "snapshot : policy non inspect → pas de fonction");
    expect(ci.ruleset == "prod", "snapshot : ruleset de la policy");
    expect(!(*snap)->script.has_value(), "snapshot : pas de script demandé → pas de bytecode");

    // Sérialisation d'un événement de log : le ruleset est publié (SPEC 7.3).
    {
        LogEvent le;
        le.rule = "bf_ssh";
        le.chain = "ingress";
        le.ruleset = "prod";
        const auto line = log_event_json(le);
        const auto v = fw::json::parse(line);
        expect(v.has_value(), "log_event_json : JSON valide");
        if (v) {
            const auto* rs = v->find("ruleset");
            expect(rs && rs->as_string() == "prod", "log_event_json : champ ruleset");
        }
    }

    // Policy inspect : fonction nommée `policy_<chaîne>` (4.1) ; interface
    // inconnue : la chaîne est absente du snapshot (comme côté noyau).
    fw::ir::Config cfg2;
    fw::ir::Chain named;
    named.name = "sortie";
    named.named = true;
    named.hook = fw::ir::Hook::Egress;
    named.iface = "lo";
    named.policy.verdict = fw::ir::Verdict::Inspect;
    fw::ir::Rule anon;
    anon.id = 8;
    anon.name = "sans_ttl";
    anon.verdict = fw::ir::Verdict::Inspect; // pas de ttl : défaut 30 s
    named.rules.push_back(anon);
    cfg2.chains.push_back(named);
    fw::ir::Chain ghost;
    ghost.name = "fantome";
    ghost.hook = fw::ir::Hook::Ingress;
    ghost.iface = "pas_une_interface";
    ghost.policy.verdict = fw::ir::Verdict::Drop;
    cfg2.chains.push_back(ghost);

    const auto rev2 = store.add(LoadRequest{}, cfg2);
    expect(rev2.has_value(), "révision 2 enregistrée");
    if (!rev2)
        return;
    st.active = rev2->number;
    st.slots = {rev2->number, rev->number};
    expect(store.save(st).has_value(), "état actif (2) sauvegardé");

    warn.clear();
    const auto snap2 = build_snapshot(11, store, warn);
    expect(snap2.has_value(), snap2 ? "" : std::string("snapshot 2 : ") + snap2.error());
    if (!snap2)
        return;
    expect((*snap2)->rules.at(8).ttl_s == fw::ir::default_inspect_ttl_s, "TTL par défaut (30 s)");
    const auto key_lo = std::make_pair(::if_nametoindex("lo"), static_cast<unsigned>(fw::ir::Hook::Egress));
    expect((*snap2)->chains.contains(key_lo), "chaîne sur lo résolue par ifindex");
    if ((*snap2)->chains.contains(key_lo)) {
        const auto& lo = (*snap2)->chains.at(key_lo);
        expect(lo.policy_verdict == LFW_INSPECT, "policy inspect reconnue");
        expect(lo.policy_function == "policy_sortie", "fonction policy_<chaîne>");
    }
    expect(!(*snap2)->chains.contains({0, static_cast<unsigned>(fw::ir::Hook::Ingress)}),
           "chaîne sur interface inconnue : ignorée");

    // Cycle de vie sans aucune map épinglée : la boucle tourne à vide (les
    // ouvertures échouent et sont retentées) et s'arrête proprement.
    StagedBin sb;
    auto spawner = Spawner::start(sb.path.string());
    expect(spawner.has_value(), spawner ? "" : std::string("Spawner::start : ") + spawner.error());
    if (!spawner)
        return;
    SlowPathOptions so;
    so.state_dir = tmp;
    so.pin_dir = tmp / "pas-de-maps";
    so.inspect_bin = sb.path.string();
    so.tick = 10ms;
    SlowPath sp(std::move(so), std::make_unique<Spawner>(std::move(*spawner)));
    sp.start();
    std::this_thread::sleep_for(150ms);
    sp.stop(); // doit joindre sans blocage ni incident
    expect(true, "slow path sans maps : cycle de vie propre");

    std::filesystem::remove_all(tmp, ec);
}

void test_compiler_and_diff() {
    auto p = fw::parser::parse_file(data_dir / "edge.fw");
    auto r = fw::sema::resolve(p.file);
    const auto img = fw::compiler::compile(r.config);
    expect(img.chains.size() == r.config.chains.size(), "une image par chaîne");
    expect(img.dynamic_ids.contains("bad_ports"), "set dynamique dans une map dédiée");
    expect(!img.set_ids.contains("bad_ports"), "set dynamique hors génération");
    if (!img.chains.empty())
        expect(img.chains[0].offload_prefix == 2, std::format("préfixe offload = 2 (mgmt-ssh, http), obtenu {}",
                                                              img.chains[0].offload_prefix));

    // Maps internes dimensionnées au contenu (5.1).
    const auto& sz = img.sizes;
    expect(sz.chains == img.chains.size(), "taille interne : chaînes");
    expect(sz.entries == img.entries.size(), "taille interne : entrées DNF");
    expect(sz.cidrs == img.cidrs.size() && sz.ports == img.ports.size(), "taille interne : sets");
    expect(sz.routes == img.routes.size() && img.routes.size() == 2, "taille interne : routes");
    // Routes (3.11) : la passerelle est traduite (famille + octets), le match
    // porte l'id de la route ; l'interface de sortie reste un nom (résolu au
    // chargement, loader).
    expect(img.routes[0].value.gw_family == 0, "route sans gateway : FIB");
    expect(img.routes[0].via == "tun0", "route : via conservé");
    expect(img.routes[1].value.gw_family == 4, "gateway v4");
    expect(img.routes[1].value.gw[0] == 203 && img.routes[1].value.gw[1] == 0 && img.routes[1].value.gw[2] == 113 &&
               img.routes[1].value.gw[3] == 1,
           "gateway : 203.0.113.1");
    expect(img.routes[0].value.match.rule_id != img.routes[1].value.match.rule_id,
           "routes : ids distincts");
    expect(img.overflows().empty(), "dans les bornes de l'ABI");

    // Buckets : rule_id d'abord, puis un slot par policy, juste après le max.
    std::uint32_t max_id = 0;
    for (const auto& c : r.config.chains)
        for (const auto& rule : c.rules)
            max_id = std::max(max_id, rule.id);
    expect(sz.limits == max_id + 1 + r.config.chains.size(), "taille interne : buckets");
    for (std::size_t i = 0; i < img.chains.size(); ++i)
        expect(img.chains[i].value.policy_limit == max_id + 1 + i, "slot de bucket de policy");
    for (const auto& c : r.config.chains)
        for (const auto& rule : c.rules)
            expect((img.limits[rule.id].interval_ns != 0) == rule.mods.limit.has_value(), "bucket à l'index rule_id");

    // Configuration vide : jamais de map de taille 0 (refusée par le noyau).
    const auto empty = fw::compiler::compile({});
    expect(empty.sizes.chains == 1 && empty.sizes.entries == 1 && empty.sizes.cidrs == 1 && empty.sizes.routes == 1,
           "tailles internes minimales = 1");

    // Une policy avec limit reçoit son bucket.
    auto pl = fw::parser::parse_string("ingress { policy inspect with limit 7/s; }", "pl.fw");
    const auto pimg = fw::compiler::compile(fw::sema::resolve(pl.file).config);
    expect(pimg.limits.at(pimg.chains.at(0).value.policy_limit).interval_ns == 1'000'000'000ull / 7,
           "bucket de la policy rempli");

    // GCRA : arithmétique entière exacte, y compris aux extrêmes.
    using fw::compiler::gcra;
    const auto hourly = gcra({.count = 1, .window_s = 3600});
    expect(hourly.interval_ns == 3'600'000'000'000ull && hourly.tolerance_ns == 0, "1/h : un paquet par heure, pas de rafale");
    const auto ten = gcra({.count = 10, .window_s = 1});
    expect(ten.interval_ns == 100'000'000 && ten.tolerance_ns == 900'000'000, "10/s : rafale de 10");
    const auto mega = gcra({.count = 5'000'000'000ull, .window_s = 1});
    expect(mega.interval_ns == 1, "débit > 1/ns : intervalle plancher de 1 ns");

    // Bitmap de ports : 1..65535 tient en 1024 mots, bits exacts aux bords.
    auto bp = fw::parser::parse_string(
        "set all = { 1..65535 }; set few = { 63, 64, 130..131 };"
        "ingress { policy drop; rule allow tcp dport all; rule allow udp dport few; }", "bp.fw");
    const auto bimg = fw::compiler::compile(fw::sema::resolve(bp.file).config);
    const auto words_of = [&](std::uint32_t set) {
        std::map<std::uint32_t, lfw_u64> w;
        for (const auto& [k, bits] : bimg.ports)
            if (k.set_id == set)
                w[k.word] = bits;
        return w;
    };
    const auto all = words_of(bimg.set_ids.at("all"));
    expect(all.size() == 1024 && all.at(0) == ~lfw_u64{1} && all.at(1023) == ~lfw_u64{0}, "1..65535 : 1024 mots, port 0 exclu");
    const auto few = words_of(bimg.set_ids.at("few"));
    expect(few.size() == 3 && few.at(0) == lfw_u64{1} << 63 && few.at(1) == 1 && few.at(2) == (lfw_u64{3} << 2),
           "63, 64, 130..131 : bits exacts");

    // TC egress indispensable seulement si la config utilise state/conns (6.2).
    expect(img.needs_flows(), "edge.fw (state, conns) exige la table de flows");
    auto plain = fw::parser::parse_string("ingress { policy drop; rule allow tcp dport 22; }", "plain.fw");
    expect(!fw::compiler::compile(fw::sema::resolve(plain.file).config).needs_flows(), "sans state/conns : pas exigée");

    // Dépassement des bornes : refusé avant tout appel noyau.
    fw::compiler::MapImage big;
    big.routes.resize(LFW_MAX_ROUTES + 1);
    expect(big.overflows().size() == 1, "dépassement détecté");

    auto q = fw::parser::parse_string("ingress on \"eth0\" { policy drop; rule \"http\" allow tcp dport 8080; rule \"new\" drop; }", "edge2.fw");
    const auto d = fw::daemon::diff(r.config, fw::sema::resolve(q.file).config);
    expect(std::ranges::contains(d.added, std::string("ingress@eth0/new")), "diff : ajout");
    expect(std::ranges::contains(d.changed, std::string("ingress@eth0/http")), "diff : modification");
    expect(std::ranges::contains(d.removed, std::string("ingress@eth0/mgmt-ssh")), "diff : retrait");
}

void test_diagnostics() {
    fw::Diagnostics d;
    for (int i = 0; i < 3; ++i)
        d.error({"a.fw", 1, 1}, fw::Code::Syntax, "même erreur");
    expect(d.error_count() == 1 && d.all().size() == 1, "doublon ignoré, décompte exact");
    for (std::size_t i = 0; i < 2 * fw::Diagnostics::max_per_file; ++i)
        d.error({"b.fw", i + 1, 1}, fw::Code::Syntax, "erreur");
    const auto shown = std::ranges::count(d.all(), std::string("b.fw"), [](const auto& x) { return x.loc.file; });
    expect(shown == fw::Diagnostics::max_per_file, "plafond de 20 affichées par fichier");
    expect(d.error_count() == 1 + 2 * fw::Diagnostics::max_per_file, "décompte complet au-delà du plafond");
    for (int i = 0; i < 5000; ++i)
        d.warning({"c.fw", static_cast<std::size_t>(i), 1}, fw::Code::WarnUnreachable, "w");
    expect(d.all().size() == 1 + fw::Diagnostics::max_per_file + 5000, "avertissements non plafonnés");
}

void test_hardening() {
    // Imbrication bornée : pas de débordement de pile, un diagnostic.
    std::string deep = "ingress { policy drop; }";
    for (int i = 0; i < 200; ++i)
        deep = "ruleset r" + std::to_string(i) + " { " + deep + " }";
    const auto dp = fw::parser::parse_string(deep, "deep.fw");
    expect(has(dp.diags, fw::Code::NestingTooDeep), "imbrication > 64 refusée");
    // Les accolades dans les chaînes et commentaires ne comptent pas.
    std::string braces = "# {{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{\n"
                         "ingress on \"{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{{\" { policy drop; }";
    expect(!has(fw::parser::parse_string(braces, "b.fw").diags, fw::Code::NestingTooDeep),
           "accolades en chaîne/commentaire ignorées");

    std::string json(10'000, '[');
    expect(!fw::json::parse(json).has_value(), "JSON trop imbriqué refusé sans débordement");

    // Protocole de contrôle : le délai de `set add` est borné (évite le wrap
    // int64 → expiration dans le passé).
    {
        const std::string req = R"({"cmd":"set","action":"add","name":"s","element":"1.2.3.4/32","timeout":99999999999999999})";
        const auto bad = fw::daemon::decode_request(as_bytes(req));
        expect(!bad.has_value(), "set add : délai > 10 ans refusé");
        const std::string ok = R"({"cmd":"set","action":"add","name":"s","element":"1.2.3.4/32","timeout":3600})";
        const auto good = fw::daemon::decode_request(as_bytes(ok));
        expect(good.has_value() && good->timeout == 3600, "set add : délai valide accepté");
    }

    // M4.1 : round-trip encode/decode des commandes stats/monitor (filtres et
    // max_events compris ; max_events=0 refusé).
    {
        fw::daemon::Request r{.cmd = fw::daemon::Cmd::Monitor,
                              .json = true,
                              .max_events = 42,
                              .filter_rule = "ssh",
                              .filter_chain = "ingress@eth0",
                              .filter_ruleset = "prod"};
        const auto bytes = fw::daemon::encode_request(r);
        const auto back = fw::daemon::decode_request(bytes);
        expect(back.has_value() && back->cmd == fw::daemon::Cmd::Monitor && back->json && back->max_events == 42 &&
                   back->filter_rule == "ssh" && back->filter_chain == "ingress@eth0" &&
                   back->filter_ruleset == "prod",
               "monitor : round-trip cmd/filtres/max_events");
        // Filtre absent : décodé vide (aucun filtrage), jamais une erreur.
        const std::string nofilter = R"({"cmd":"monitor"})";
        const auto nf = fw::daemon::decode_request(as_bytes(nofilter));
        expect(nf.has_value() && nf->filter_ruleset.empty() && nf->filter_rule.empty() && nf->filter_chain.empty(),
               "monitor : filtres absents → vides");
        const std::string zero = R"({"cmd":"monitor","max_events":0})";
        const auto bad = fw::daemon::decode_request(as_bytes(zero));
        expect(!bad.has_value(), "monitor : max_events=0 refusé");
        fw::daemon::Request s{.cmd = fw::daemon::Cmd::Stats, .json = true};
        const auto sb = fw::daemon::encode_request(s);
        const auto sback = fw::daemon::decode_request(sb);
        expect(sback.has_value() && sback->cmd == fw::daemon::Cmd::Stats && sback->json && !sback->prom,
               "stats : round-trip");
        fw::daemon::Request sp{.cmd = fw::daemon::Cmd::Stats, .prom = true};
        const auto spb = fw::daemon::encode_request(sp);
        const auto spback = fw::daemon::decode_request(spb);
        expect(spback.has_value() && spback->cmd == fw::daemon::Cmd::Stats && !spback->json && spback->prom,
               "stats --prom : round-trip");
    }

    // Politique de confiance (8.2) : un fichier n'appartenant pas à root est
    // refusé en mode déploiement, accepté sinon.
    if (::geteuid() != 0) {
        const auto file = data_dir / "prod.fw";
        expect(fw::untrusted_reason(file).has_value(), "fichier non-root détecté");
        const auto strict = fw::parser::parse_file(file, {.trusted_files_only = true});
        expect(has(strict.diags, fw::Code::UntrustedFile) && strict.file.items.empty(),
               "déploiement root : fichier refusé avant lecture");
        expect(!has(fw::parser::parse_file(file).diags, fw::Code::UntrustedFile), "check : pas de restriction");
    } else {
        // Root : un grand-parent inscriptible (non sticky) fait échouer le
        // contrôle même si le fichier et son parent sont propres (8.2).
        const auto base = std::filesystem::temp_directory_path() / std::format("lfw-trust-{}", ::getpid());
        std::error_code ec;
        std::filesystem::remove_all(base, ec);
        const auto mid = base / "mid";
        const auto file = mid / "ok.fw";
        std::filesystem::create_directories(mid, ec);
        { std::ofstream(file) << "ingress { policy allow; }"; }
        std::filesystem::permissions(base, std::filesystem::perms::owner_all, ec);
        std::filesystem::permissions(mid, std::filesystem::perms::owner_all, ec);
        std::filesystem::permissions(file, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                                     ec);
        expect(!fw::untrusted_reason(file).has_value(),
               "arborescence root propre (sticky /tmp ok) : accepté");
        std::filesystem::permissions(base,
                                     std::filesystem::perms::owner_all | std::filesystem::perms::group_write |
                                         std::filesystem::perms::others_write,
                                     ec);
        expect(fw::untrusted_reason(file).has_value(),
               "grand-parent inscriptible non sticky : refusé (substitution par renommage)");
        std::filesystem::remove_all(base, ec);
    }
}

void test_store() {
    const auto dir = fs::temp_directory_path() / std::format("lfwall-test-{}", ::getpid());
    fs::remove_all(dir);
    fw::daemon::Store s(dir);
    auto p = fw::parser::parse_file(data_dir / "edge.fw");
    const auto cfg = fw::sema::resolve(p.file).config;
    const auto r1 = s.add({.file = "/x/edge.fw"}, cfg);
    const auto r2 = s.add({.file = "/x/edge.fw", .root = "r"}, cfg);
    expect(r1 && r2 && r1->number == 1 && r2->number == 2, "révisions auto-incrémentées");
    const auto back = s.revision(2);
    expect(back && back->request.root == "r" && back->config.chains.size() == cfg.chains.size(), "relecture de révision");
    fw::daemon::State st{.active = 2, .generation = 1, .slots = {1, 2},
                         .last = fw::daemon::LoadRequest{.file = "/x/edge.fw"}, .extra_rulesets = {"b", "a"}};
    expect(s.save(st).has_value(), "écriture de l'état");
    const auto st2 = s.state();
    expect(st2 && st2->active == 2 && st2->extra_rulesets == std::vector<std::string>{"b", "a"}, "relecture de l'état");
    expect(st2 && st2->generation == 1 && st2->slots == std::array<std::uint32_t, 2>{1, 2},
           "révisions par slot de génération");
    fs::remove_all(dir);
}

// Exécute `body` dans un enfant forké ; renvoie le statut waitpid (-1 si fork échoue).
int run_child(const std::function<void()>& body) {
    const pid_t pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        body();
        _exit(0);
    }
    int status = 0;
    waitpid(pid, &status, 0);
    return status;
}

bool killed_by_sigsys(int st) { return WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS; }

bool contient(const std::vector<const char*>& v, std::string_view name) {
    return std::ranges::any_of(v, [&](const char* n) { return name == n; });
}

void test_seccomp() {
    expect(killed_by_sigsys(run_child([] {
               if (!fw::daemon::lock_down())
                   _exit(2);
               const int fd = open("/etc/hostname", O_RDONLY);
               (void)fd;
           })),
           "open refusé après verrouillage (SIGSYS)");
    expect(killed_by_sigsys(run_child([] {
               if (!fw::daemon::lock_down())
                   _exit(2);
               const int fd = socket(AF_INET, SOCK_STREAM, 0);
               (void)fd;
           })),
           "socket refusé après verrouillage (SIGSYS)");
    expect(killed_by_sigsys(run_child([] {
               if (!fw::daemon::lock_down())
                   _exit(2);
               void* p = mmap(nullptr, 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
               (void)p;
           })),
           "mmap PROT_EXEC refusé après verrouillage (SIGSYS)");

    // Contrôle positif : le travail permis reste possible (getpid, write, mmap anonyme sans PROT_EXEC).
    int p[2];
    expect(pipe(p) == 0, "pipe");
    const int st = run_child([&] {
        if (!fw::daemon::lock_down())
            _exit(2);
        (void)getpid();
        void* m = mmap(nullptr, 1 << 20, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m == MAP_FAILED)
            _exit(3);
        if (write(p[1], "x", 1) != 1)
            _exit(4);
    });
    expect(WIFEXITED(st) && WEXITSTATUS(st) == 0, "travail permis après verrouillage (sortie 0)");
    char c = 0;
    expect(::read(p[0], &c, 1) == 1 && c == 'x', "écriture dans le pipe après verrouillage");
    close(p[0]);
    close(p[1]);
}

// S6 (CWE-367) — ouverture en confiance fd-basée : le fichier ouvert est celui
// contrôlé, la lecture passe par le même descripteur ; un lien symbolique
// final est refusé, un fichier non régulier ou inscriptible par le groupe/
// les autres aussi. Le parseur (parser.cpp) passe par la même fonction.
void test_open_trusted() {
    const auto base = fs::temp_directory_path() / std::format("lfw-trust-fd-{}", ::getpid());
    fs::remove_all(base);
    fs::create_directories(base / "d");
    const auto chemin = base / "d" / "ok.txt";
    { std::ofstream f(chemin); f << "contenu"; }

    // Ouverture ordinaire (mode `check`) : fd + fstat cohérents, lecture fd.
    {
        auto t = fw::open_trusted(chemin, false);
        expect(t.has_value(), "ouverture ordinaire acceptée");
        if (t) {
            struct ::stat st0{};
            expect(::stat(chemin.c_str(), &st0) == 0 && t->st.st_ino == st0.st_ino && t->st.st_dev == st0.st_dev,
                   "TrustedOpen.st = fstat du fichier réellement ouvert");
            const auto lu = fw::read_from_fd(t->fd.get());
            expect(lu && *lu == "contenu", "lecture complète depuis le fd");
        }
    }

    if (::geteuid() != 0) {
        // Mode confiance (déploiement root) : tout fichier non root est refusé.
        expect(!fw::open_trusted(chemin, true).has_value(), "mode confiance : fichier non root refusé (uid)");
    } else {
        auto t = fw::open_trusted(chemin, true);
        expect(t.has_value(), "mode confiance : fichier root accepté");
    }

    // Échappement par lien symbolique final : le fichier ouvert ne peut pas
    // être un lien (O_NOFOLLOW/openat2) — refus.
    {
        const auto esc = base / "esc.fw";
        std::error_code ec;
        fs::create_symlink("/etc/hostname", esc, ec);
        if (!ec)
            expect(!fw::open_trusted(esc, true).has_value(), "lien symbolique final : refusé (O_NOFOLLOW)");
    }

    // Fichier non régulier (FIFO) : refus.
    {
        const auto fifo = base / "d" / "pipe.fw";
        expect(::mkfifo(fifo.c_str(), 0644) == 0, "mkfifo de test");
        const auto r = fw::open_trusted(fifo, true);
        expect(!r.has_value(), "FIFO : refusé (pas un fichier régulier)");
        if (::geteuid() == 0 && r)
            expect(r.error().find("fichier régulier") != std::string::npos,
                   "FIFO : refusé pour la bonne raison (root)");
    }

    // Inscription groupe/autres : refus (le contenu compte, pas le porteur).
    {
        const auto gwr = base / "d" / "groupe.fw";
        { std::ofstream f(gwr); f << "ingress { policy drop; }"; }
        std::error_code ec;
        fs::permissions(gwr, fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_write, ec);
        expect(!fw::open_trusted(gwr, true).has_value(), "modifiable par le groupe : refusé");
    }

    // Répertoire parent inscriptible non sticky : refus (substitution possible).
    {
        const auto mid = base / "ouvert";
        const auto fichier = mid / "x.fw";
        std::error_code ec;
        fs::create_directories(mid, ec);
        { std::ofstream f(fichier); f << "ingress { policy allow; }"; }
        fs::permissions(mid, fs::perms::owner_all | fs::perms::group_write | fs::perms::others_write, ec);
        expect(!fw::open_trusted(fichier, true).has_value(),
               "répertoire parent inscriptible non sticky : refusé (substitution)");
    }

    // Parité avec le parseur : un include via un lien sortant ne doit pas
    // contourner la politique (le parseur passe par open_trusted — S6).
    if (::geteuid() != 0) {
        const auto incl = base / "d" / "inc.fw";
        { std::ofstream f(incl); f << "include \"../fuites/ok.fw\";"; }
        const auto p = fw::parser::parse_file(incl, {.trusted_files_only = true});
        expect(has(p.diags, fw::Code::UntrustedFile) || has(p.diags, fw::Code::IncludeNotFound),
               "parseur : chemin de confiance fd-basé appliqué");
    }

    fs::remove_all(base);
}

// S9 — mapping des deux niveaux : les listes par noms se résolvent sans
// coquille silencieuse, les refus obligatoires sont bien là, l'allowlist ne
// rouvre rien que la denylist tue (intersection vide).
void test_seccomp_mapping() {
    const auto deny = fw::daemon::denylist_syscalls();
    const auto allow = fw::daemon::worker_allowlist_syscalls();
    expect(!deny.empty() && !allow.empty(), "listes seccomp non vides");

    // Refus obligatoires (S9 : ne jamais régresser sur bpf()/open*/exec/socket,
    // ajouter process_vm_*/userfaultfd).
    for (const char* req : {"open", "openat", "openat2", "socket", "execve", "execveat", "fork", "vfork", "ptrace",
                            "bpf", "process_vm_readv", "process_vm_writev", "userfaultfd", "io_uring_setup",
                            "io_uring_enter"})
        expect(contient(deny, req), std::format("denylist contient {}", req));

    // Profil boucle d'événements du worker : le minimum vital est présent.
    for (const char* req : {"read", "write", "send", "recv", "sendto", "recvfrom", "sendmsg", "recvmsg", "poll",
                            "exit", "exit_group", "rt_sigreturn", "futex", "clock_gettime", "nanosleep",
                            "clock_nanosleep", "brk", "mmap", "munmap", "mremap", "madvise", "close", "fcntl",
                            "getpid", "gettid", "epoll_wait", "epoll_ctl", "epoll_create1", "epoll_pwait", "ppoll"})
        expect(contient(allow, req), std::format("allowlist worker contient {}", req));
    // O1: ioctl must NOT be allowed (FIOSETOWN/FIOASYNC/SIOCSPGRP reopen SIGIO-kill).
    expect(!contient(allow, "ioctl"), "O1: ioctl absent de l'allowlist worker");

    // L'allowlist ne rouvre jamais un nom tué par la denylist (KILL finirait
    // par l'emporter, mais la volonté doit rester explicite).
    for (const char* n : deny)
        expect(!contient(allow, n), std::format("{} : ni allowlist ni denylist", n));
    // Pas de doublon à l'intérieur d'une liste (typo de maintenance).
    const auto unique = [](const std::vector<const char*>& v) {
        return std::set<std::string_view>(v.begin(), v.end()).size() == v.size();
    };
    expect(unique(deny) && unique(allow), "listes seccomp sans doublon");
    // Pas de nom hors alphabet syscall (typo), chaque nom se résout (faute
    // d'orthographe = refus silencieux sinon).
    const auto bien_forme = [](const char* n) {
        const std::string_view name{n};
        for (const char c : name)
            if (!std::isalnum(static_cast<unsigned char>(c)) && c != '_')
                return false;
        return !name.empty() && std::isalpha(static_cast<unsigned char>(name.front())) != 0;
    };
    for (const char* n : deny)
        expect(bien_forme(n), std::format("denylist : nom bien formé ({})", n));
    for (const char* n : allow)
        expect(bien_forme(n), std::format("allowlist : nom bien formé ({})", n));
}

// S9 — comportement effectif des deux filtres : worker minimal vivant sous
// l'allowlist, et refus EPERM hors liste (le KILL de la denylist reste
// prioritaire pour les noms tués).
void test_seccomp_deux_niveaux() {
    if (std::getenv("LFWALL_NO_SECCOMP_TEST"))
        return; // architecture/noyau sans filtre utile : voir rapport
#if defined(__SANITIZE_ADDRESS__)
    // The forked child inherits the ASan runtime, and the pass-2 allowlist
    // (default EPERM) blocks the syscalls ASan needs, so the child aborts
    // before the assertions. The two-tier filter is exercised by the
    // non-instrumented build (ctest in build/), which is the right place for
    // it: ASan and a strict seccomp sandbox are mutually exclusive.
    std::println("  (ASan : test des deux niveaux ignoré — le runtime ASan exige des syscalls hors allowlist)");
    return;
#endif
    int sv[2];
    expect(::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) == 0, "socketpair (test deux niveaux)");
    int rp[2];
    expect(::pipe(rp) == 0, "pipe (test deux niveaux)");

    // 1. Le KILL de la denylist reste prioritaire sur l'ALLOW de la passe 2 :
    // un open() après les deux filtres est toujours SIGSYS.
    expect(killed_by_sigsys(run_child([] {
               if (!fw::daemon::lock_down())
                   _exit(2);
               if (!fw::daemon::apply_worker_allowlist())
                   _exit(3);
               const int fd = open("/etc/hostname", O_RDONLY);
               (void)fd;
           })),
           "open : KILL de la denylist prioritaire (SIGSYS sous deux niveaux)");

    // 2. Hors allowlist et hors denylist : EPERM (passe 2), pas de SIGSYS —
    // preuve que la passe 2 est réellement installée.
    // H1 + O1: also verify fcntl(F_SETOWN) and ioctl(FIOSETOWN) fail with EPERM.
    expect(run_child([&] {
               if (!fw::daemon::lock_down())
                   _exit(2);
               if (!fw::daemon::apply_worker_allowlist())
                   _exit(3);
               // getrandom n'est ni dans la denylist ni dans l'allowlist.
               const long r = ::syscall(SYS_getrandom, nullptr, 8, 0);
               if (r != -1 || errno != EPERM)
                   _exit(4);
               const pid_t me = ::getpid();
               if (::fcntl(sv[1], F_SETOWN, me) != -1 || errno != EPERM)
                   _exit(5);
               int owner = static_cast<int>(me);
               if (::ioctl(sv[1], FIOSETOWN, &owner) != -1 || errno != EPERM)
                   _exit(6);
           }) == 0,
           "getrandom / fcntl(F_SETOWN) / ioctl(FIOSETOWN) : EPERM sous passe 2");

    // 3. Contrôle positif : la boucle d'un worker (send/recv SEQPACKET, mmap
    // anonyme R|W, getpid, write stderr) reste vivante sous les deux filtres.
    const int st3 = run_child([&] {
        if (!fw::daemon::lock_down())
            _exit(2);
        if (!fw::daemon::apply_worker_allowlist())
            _exit(3);
        const std::string m = "ping";
        if (::send(sv[1], m.data(), m.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(m.size()))
            _exit(4);
        if (::mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) == MAP_FAILED)
            _exit(5);
        (void)getpid();
        (void)::write(rp[1], "x", 1);
        _exit(0);
    });
    expect(WIFEXITED(st3) && WEXITSTATUS(st3) == 0, "worker minimal vivant sous les deux filtres");
    char b[4] = {};
    expect(::recv(sv[0], b, sizeof b, 0) == 4 && std::string_view(b, 4) == "ping",
           "message SEQPACKET reçu du worker filtré");
    char c = 0;
    expect(::read(rp[0], &c, 1) == 1 && c == 'x', "écriture pipe après deux niveaux");
    ::close(sv[0]);
    ::close(sv[1]);
    ::close(rp[0]);
    ::close(rp[1]);
}

// Le démon sur socket Unix doit rendre exactement les mêmes octets qu'un appel direct au Service.
void test_daemon_parity() {
    const auto base = fs::temp_directory_path() / std::format("lfwall-daemon-{}", ::getpid());
    fs::remove_all(base);
    fs::create_directories(base);
    const auto state = base / "state", pins = base / "pins", sock = base / "s.sock";
    const fs::path bad = base / "bad.fw";
    {
        std::ofstream(bad) << "table inet filter {\n  chain input {\n    accept accept @@\n  }\n";
    }

    // Le démon lit l'objet BPF au démarrage (échec fermé) ; ces commandes n'y touchent pas,
    // un fichier lisible quelconque suffit.
    const std::string st = state.string(), pn = pins.string(), sk = sock.string(), bd = bad.string();
    // SIGHUP (SPEC 7.1) : le démon recharge au lieu de s'arrêter. La seule
    // trace observable côté test est son stderr : on le capture par un tube
    // (le tube est vidé régulièrement, sa capacité suffit largement).
    int errp[2] = {-1, -1};
    const bool have_pipe = ::pipe(errp) == 0;
    if (have_pipe)
        ::fcntl(errp[0], F_SETFL, O_NONBLOCK);
    const pid_t pid = ::fork();
    if (pid == 0) {
        if (have_pipe) {
            ::close(errp[0]);
            ::dup2(errp[1], STDERR_FILENO); // dup2 : le fd 2 n'est pas CLOEXEC
            ::close(errp[1]);
        }
        ::execl(LFWALLD_BIN, LFWALLD_BIN, "--state-dir", st.c_str(), "--pin-dir", pn.c_str(), "--socket", sk.c_str(),
                "--bpf-object", bd.c_str(), static_cast<char*>(nullptr));
        _exit(127);
    }
    if (have_pipe)
        ::close(errp[1]);
    expect(pid > 0, "fork du démon");
    if (pid <= 0)
        return;
    // Vide le tube sans bloquer et accumule dans `acc`.
    std::string daemon_err;
    const auto drain = [&] {
        if (!have_pipe)
            return;
        std::array<char, 4096> buf{};
        for (;;) {
            const ssize_t n = ::read(errp[0], buf.data(), buf.size());
            if (n <= 0)
                return;
            daemon_err.append(buf.data(), static_cast<std::size_t>(n));
        }
    };

    // Attente de disponibilité : connexion d'essai répétée (max ~5 s).
    bool ready = false;
    for (int i = 0; i < 100 && !ready; ++i) {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_un a{};
        a.sun_family = AF_UNIX;
        std::ranges::copy(sk, std::span<char>{a.sun_path}.begin());
        std::span<char>{a.sun_path}[sk.size()] = '\0';
        ready = ::connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0;
        ::close(fd); // trame vide/absente : le démon rejette et continue
        if (!ready)
            ::usleep(50'000);
    }
    expect(ready, "démon prêt");

    if (ready) {
        using fw::daemon::Cmd;
        using fw::daemon::Request;
        const fw::daemon::ServicePaths paths{state, pins, fw::daemon::default_bpf_object()};
        struct Case { const char* name; Request req; };
        Request ls{.cmd = Cmd::Ruleset, .action = "list"};
        Request stj{.cmd = Cmd::Status, .json = true};
        Request ld{.cmd = Cmd::Load, .load = {.file = bad.string()}};
        for (const auto& c : {Case{"ruleset list", ls}, Case{"status --json", stj}, Case{"load (erreur de syntaxe)", ld}}) {
            const auto got = fw::daemon::send_command(sock, c.req);
            fw::daemon::Service svc(paths);
            fw::daemon::Output o;
            const int rc = fw::daemon::dispatch(c.req, svc, o);
            expect(got.has_value(), std::format("{} : {}", c.name, got ? "" : got.error()));
            if (!got)
                continue;
            expect(got->exit == rc, std::format("{} : code de sortie ({} vs {})", c.name, got->exit, rc));
            expect(got->out == o.out, std::format("{} : stdout identique", c.name));
            expect(got->err == o.err, std::format("{} : stderr identique", c.name));
            expect(!o.out.empty() || !o.err.empty(), std::format("{} : sortie non vide", c.name));
            if (std::string_view(c.name).starts_with("ruleset"))
                expect(rc == 1 && o.err == "lfwall : aucune configuration chargée\n", "ruleset list : état vide");
            if (std::string_view(c.name).starts_with("load"))
                expect(o.err.contains("\n") && o.err.size() > 20, "load : diagnostics multi-lignes");
        }
        // Les connexions d'essai sans trame (sondage) ont été rejetées : le démon survit.
        expect(fw::daemon::send_command(sock, ls).has_value(), "démon toujours en service");

        // SIGHUP (SPEC 7.1) : rechargement du dernier fichier chargé, pas un
        // arrêt. L'état est vide ici : le rechargement échoue proprement
        // (trace sur stderr) et le démon reste en service sur la config
        // précédente — c'est exactement le contrat de `lfwall reload`.
        drain(); // bruit de démarrage déjà consommé
        daemon_err.clear();
        ::kill(pid, SIGHUP);
        bool saw_reload = false;
        for (int i = 0; i < 40 && !saw_reload; ++i) { // max ~2 s
            ::usleep(50'000);
            drain();
            saw_reload = daemon_err.contains("SIGHUP");
        }
        expect(saw_reload, "SIGHUP : rechargement déclenché (trace stderr)");
        expect(daemon_err.contains("rechargement échoué"), "SIGHUP : état vide → échec propre, pas d'arrêt");
        expect(fw::daemon::send_command(sock, ls).has_value(), "démon en service après SIGHUP");
        // Un second SIGHUP ne doit pas tuer le démon non plus (boucle de sigwait).
        ::kill(pid, SIGHUP);
        ::usleep(200'000);
        expect(fw::daemon::send_command(sock, ls).has_value(), "démon en service après deux SIGHUP");
    }

    ::kill(pid, SIGTERM);
    int status = 0;
    ::waitpid(pid, &status, 0);
    expect(WIFEXITED(status) && WEXITSTATUS(status) == 0, "démon : arrêt propre sur SIGTERM");
    expect(!fs::exists(sock), "socket supprimé à l'arrêt");
    if (have_pipe)
        ::close(errp[0]);
    fs::remove_all(base);
}

// Lit un champ hexadécimal de /proc/self/status (CapEff, CapPrm, CapBnd).
unsigned long long proc_cap_field(const std::string& key) {
    std::ifstream in("/proc/self/status");
    std::string line;
    while (std::getline(in, line))
        if (line.starts_with(key + ":")) return std::stoull(line.substr(key.size() + 1), nullptr, 16);
    return ~0ULL;
}

void test_capabilities() {
    if (!fw::daemon::caps_supported()) {
        std::println("    (note : support capacités absent à la compilation — test ignoré)");
        return;
    }
    if (::geteuid() != 0) {
        expect(fw::daemon::drop_caps().has_value(), "drop_caps : no-op hors root");
        std::println("    (note : masque de capacités non vérifié hors root ; lancer avec sudo)");
        return;
    }
    // CAP_NET_ADMIN=12, CAP_PERFMON=38, CAP_BPF=39.
    constexpr unsigned long long mask = (1ULL << 39) | (1ULL << 12) | (1ULL << 38);
    const pid_t pid = ::fork();
    if (pid == 0) {
        const bool ok = fw::daemon::drop_caps().has_value() && proc_cap_field("CapEff") == mask &&
                        proc_cap_field("CapPrm") == mask && proc_cap_field("CapBnd") == mask;
        ::_exit(ok ? 0 : 1);
    }
    int status = 0;
    ::waitpid(pid, &status, 0);
    expect(WIFEXITED(status) && WEXITSTATUS(status) == 0, "CapEff/CapPrm/CapBnd = BPF+NET_ADMIN+PERFMON exactement");
}

// S5 : SHA-256 — vecteurs standard du NIST (FIPS 180-4, appendice B) plus le
// message d'un million de « a ». Le non-respect d'un seul vecteur invalide la
// comparaison d'empreinte de l'objet BPF.
void test_sha256() {
    using fw::sha256_hex;
    expect(sha256_hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
           "SHA-256 : chaîne vide (vecteur 1)");
    expect(sha256_hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
           "SHA-256 : « abc » (vecteur 2)");
    expect(sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
               "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
           "SHA-256 : vecteur 448 bits (frontière de bloc)");
    // Bourrage sur deux blocs : 55 o (juste avant), 56 o (le dernier octet du
    // bourrage longueur déborde sur un bloc de plus). Valeurs obtenues avec
    // sha256sum(1) — pas autogénérées.
    expect(sha256_hex(std::string(55, 'x')) == "d5e285683cd4efc02d021a5c62014694958901005d6f71e89e0989fac77e4072",
           "SHA-256 : 55 octets (fin de premier bloc)");
    expect(sha256_hex(std::string(56, 'x')) == "04c26261370ee7541549d16dee320c723e3fd14671e66a099afe0a377c16888e",
           "SHA-256 : 56 octets (bourrage sur second bloc)");
    const auto million = sha256_hex(std::string(1'000'000, 'a'));
    expect(million == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
           "SHA-256 : un million de « a » (multi-blocs)");
    // Normalisation : casse quelconque, rejet des longueurs / caractères faux.
    expect(fw::normalize_sha256(std::string(64, 'A')).has_value(), "normalize : majuscules acceptées");
    expect(*fw::normalize_sha256(std::string(64, 'A')) == std::string(64, 'a'), "normalize : minuscules produites");
    expect(!fw::normalize_sha256("xyz").has_value(), "normalize : 3 caractères refusés");
    expect(!fw::normalize_sha256(std::string(63, '0')).has_value(), "normalize : 63 caractères refusés");
    expect(!fw::normalize_sha256(std::string(64, 'g')).has_value(), "normalize : hexadécimal invalide refusé");
}

// S5 : parseur SHASUMS256.txt (format sha256sum : « <empreinte> [ *]<fichier> »,
// commentaires et lignes vides ignorés, ligne mal formée = erreur nommée).
void test_shasums() {
    using fw::daemon::parse_shasums256;
    const auto trois = parse_shasums256(
        "# SHASUMS256.txt généré par sha256sum\n"
        "\n"
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  lfwall.bpf.o\n"
        "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *lfwall.bpf.o.sig\n");
    expect(trois.has_value(), trois ? "" : "SHASUMS : " + trois.error());
    if (trois) {
        expect(trois->size() == 2, "SHASUMS : 2 entrées");
        expect((*trois)[0].path == "lfwall.bpf.o", "SHASUMS : chemin texte");
        expect((*trois)[1].path == "lfwall.bpf.o.sig", "SHASUMS : indicateur binaire « * » retiré");
        expect((*trois)[1].digest == "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
               "SHASUMS : empreinte en minuscules");
    }
    expect(!parse_shasums256("zz  pas-une-empreinte").has_value(), "SHASUMS : ligne invalide = erreur");
    expect(!parse_shasums256(std::string(64, '0')).has_value(), "SHASUMS : nom de fichier manquant = erreur");
    expect(parse_shasums256("# seulement un commentaire").has_value(), "SHASUMS : fichier de commentaires vide accepté");
}

// S10 : avertissements sysctl (valeurs injectées — jamais de /proc réel ici).
void test_sysctl_audit() {
    using fw::daemon::SysctlStates;
    expect(fw::daemon::sysctl_audit_warnings({.unprivileged_bpf_disabled = 2, .bpf_jit_harden = 2}).empty(),
           "sysctl : conforme → aucun avertissement");
    const auto w1 = fw::daemon::sysctl_audit_warnings({.unprivileged_bpf_disabled = 0, .bpf_jit_harden = 0});
    expect(w1.size() == 2, "sysctl : 2 écarts signalés");
    expect(w1[0].contains("unprivileged_bpf_disabled"), "sysctl : bpf_disabled cité");
    expect(w1[1].contains("bpf_jit_harden"), "sysctl : jit_harden cité");
    const auto w2 = fw::daemon::sysctl_audit_warnings({});
    expect(w2.size() == 2 && w2[0].contains("illisible"), "sysctl : valeurs illisibles signalées");
    const auto line = fw::daemon::sysctl_audit_line({.unprivileged_bpf_disabled = 1, .bpf_jit_harden = 3});
    expect(line.contains("audit noyau") && line.contains("kernel.unprivileged_bpf_disabled=1"),
           "audit : ligne machine-lisible avec valeur réelle");
    expect(line.contains("ecarts") || line.contains("écarts"), "audit : les écarts sont listés");
}

// S5 : vérification d'intégrité de l'objet BPF (flag > env > SHASUMS256.txt ;
// divergence = refus, absence d'attendu = avertissement).
void test_verify_bpf_object() {
    using fw::daemon::verify_bpf_object;
    const std::string contenu = "octets-de-test-du-programme-bpf";
    const auto bytes = as_bytes(contenu);
    const auto reel = fw::sha256_hex(contenu); // lui-même testé sur les vecteurs NIST
    const fs::path chemin = "/usr/local/lib/lfwall/lfwall.bpf.o";

    // Drapeau correct / divergent / mal formé.
    expect(!verify_bpf_object(bytes, chemin, reel, "").error, "S5 : drapeau conforme → aucun refus");
    const auto divergent = verify_bpf_object(bytes, chemin, std::string(64, '0'), "");
    expect(divergent.error && divergent.error->contains("refus de charger") && divergent.error->contains(reel),
           "S5 : divergence drapeau → refus avec empreintes nommées");
    expect(verify_bpf_object(bytes, chemin, "court", "").error.has_value(), "S5 : drapeau mal formé → refus");

    // Variable d'environnement en retrait du drapeau.
    const auto env = verify_bpf_object(bytes, chemin, "", reel);
    expect(!env.error && env.source == "LFWALL_BPF_SHA256", "S5 : env consultée si drapeau absent");
    expect(verify_bpf_object(bytes, chemin, reel, "pas-hex").source == "--bpf-sha256",
           "S5 : le drapeau prime sur l'environnement");

    // Aucun attendu : avertissement visible, pas de refus (flux de dev).
    const auto rien = verify_bpf_object(bytes, chemin, "", "");
    expect(!rien.error && rien.expected == std::nullopt && !rien.warnings.empty(),
           "S5 : absence d'attendu = avertissement (pas de refus)");

    // SHASUMS256.txt temporaire à côté d'une copie de l'objet.
    const auto base = fs::temp_directory_path() / std::format("lfw-shasums-{}", ::getpid());
    fs::remove_all(base);
    fs::create_directories(base / "lib");
    const auto objet = base / "lib" / "lfwall.bpf.o";
    { std::ofstream(objet, std::ios::binary) << contenu; }
    { std::ofstream(base / "lib" / "SHASUMS256.txt") << "# généré\n" << reel << "  lfwall.bpf.o\n"; }
    const auto utilise = verify_bpf_object(bytes, objet, "", "");
    expect(!utilise.error && utilise.source == "SHASUMS256.txt", "S5 : SHASUMS256.txt pris en compte");
    { std::ofstream(base / "lib" / "SHASUMS256.txt") << std::string(64, 'f') << "  lfwall.bpf.o\n"; }
    expect(verify_bpf_object(bytes, objet, "", "").error.has_value(), "S5 : SHASUMS divergent → refus");
    fs::remove_all(base);
}

// Borne de chaîne post-fusion (SPEC 3.8) : 4096 règles acceptées, 4097
// refusées — y compris quand le dépassement naît de la fusion d'héritage.
// La constante du semi est la constante ABI partagée avec le noyau
// (LFW_MAX_RULES), donc la borne testée ici est celle du déploiement.
void test_chain_bound() {
    using enum fw::Code;
    static_assert(fw::sema::max_rules_per_chain == 4096, "SPEC 3.8 : 4096 règles par chaîne");
    static_assert(fw::sema::max_rules_per_chain == LFW_MAX_RULES, "borne du semi = borne ABI");

    const auto chaine = [](std::size_t n, std::string_view hook = "ingress") {
        std::string src = std::format("{} {{ policy drop;", hook);
        for (std::size_t i = 0; i < n; ++i)
            src += std::format(" rule \"r{}\" allow tcp dport {};", i, 1 + (i % 60000));
        src += " }";
        return src;
    };

    // Exactement à la borne : accepté.
    {
        auto p = fw::parser::parse_string(chaine(fw::sema::max_rules_per_chain), "b.fw");
        auto r = fw::sema::resolve(p.file);
        expect(!r.diags.has_errors(), "4096 règles : aucune erreur");
        if (r.diags.has_errors())
            dump(r.diags);
        expect(!r.config.chains.empty() && r.config.chains.at(0).rules.size() == fw::sema::max_rules_per_chain,
               "4096 règles : toutes présentes dans l'IR");
    }
    // Une de plus : refusé.
    expect_code(chaine(fw::sema::max_rules_per_chain + 1), ChainTooManyRules);

    // Dépassement par fusion parent + enfant (chaque chaîne est sous la borne).
    {
        auto p = fw::parser::parse_string(std::format(
            "ruleset base {{ {} }}\n"
            "ruleset enfant extends base {{ {} }}\n",
            chaine(3000), chaine(2000)), "f.fw");
        auto r = fw::sema::resolve(p.file, {.root_ruleset = "enfant"});
        expect(has(r.diags, ChainTooManyRules), "fusion 3000 + 2000 : borne appliquée après fusion");
        if (!has(r.diags, ChainTooManyRules))
            dump(r.diags);
    }
}

// 7.3 : les compteurs hors règles/policies (hits de cache, remontées,
// redirections par route) vivent dans une troisième plage d'ids (xdp/abi.h),
// sans collision avec les rule_id (< LFW_POLICY_ID_BASE) ni les policy_id
// (LFW_POLICY_ID_BASE + index de chaîne < LFW_MAX_CHAINS).
void test_stats_ids() {
    static_assert(LFW_STAT_ID_BASE > LFW_POLICY_ID_BASE + LFW_MAX_CHAINS, "plage stats au-delà des policy_id");
    static_assert(LFW_STAT_CACHE_HIT == LFW_STAT_ID_BASE, "hit de cache = première clé de la plage stats");
    static_assert(LFW_STAT_UPLOAD == LFW_STAT_ID_BASE + 1, "remontées = deuxième clé de la plage stats");
    static_assert(LFW_STAT_REDIRECT_BASE > LFW_STAT_UPLOAD, "redirections après les compteurs globaux");
    static_assert(LFW_STAT_REDIRECT_BASE + LFW_MAX_ROUTES < LFW_STAT_ID_BASE + 1000000,
                  "plage des redirections par route bornée par LFW_MAX_ROUTES");

    // Ids réels d'une configuration compilée : règles et policies restent sous
    // la plage stats.
    auto p = fw::parser::parse_file(data_dir / "edge.fw");
    auto r = fw::sema::resolve(p.file);
    const auto img = fw::compiler::compile(r.config);
    expect(!img.chains.empty(), "edge.fw : au moins une chaîne");
    for (std::size_t i = 0; i < img.chains.size(); ++i) {
        const auto pid = img.chains[i].value.policy_id;
        expect(pid >= LFW_POLICY_ID_BASE && pid < LFW_POLICY_ID_BASE + LFW_MAX_CHAINS,
               std::format("policy_id {} dans sa plage", pid));
        expect(pid < LFW_STAT_ID_BASE, "policy_id hors de la plage stats");
    }
    for (const auto& ch : r.config.chains)
        for (const auto& rule : ch.rules)
            expect(rule.id < LFW_POLICY_ID_BASE, std::format("rule_id {} sous LFW_POLICY_ID_BASE", rule.id));

    // Routes (3.11) : route_id = 1..N, N ≤ LFW_MAX_ROUTES (chaque route
    // produit au moins une entrée de la map `lfw_routes`) — la clé de stats
    // LFW_STAT_REDIRECT_BASE + route_id reste donc dans la plage stats.
    expect(!r.config.routes.empty(), "edge.fw : au moins une route");
    for (const auto& rt : r.config.routes) {
        expect(rt.id >= 1 && rt.id < LFW_MAX_ROUTES, std::format("route_id {} dans [1, LFW_MAX_ROUTES)", rt.id));
        const auto key = LFW_STAT_REDIRECT_BASE + rt.id;
        expect(key > LFW_STAT_UPLOAD && key < LFW_STAT_ID_BASE + 1000000,
               std::format("clé de stats de la route {} dans la plage stats", rt.id));
    }
    // Le compilateur pose l'id de la route dans `match.rule_id` : c'est la
    // valeur que le noyau lit pour compter la redirection (route_mark.route_id).
    for (const auto& ri : img.routes)
        expect(ri.value.match.rule_id == ri.route_id, "id de route porté par l'entrée compilée");
}

// NAT (10.2, ABI v9) : clause egress `masquerade | snat to <IPv4>`, exclusivité,
// familles ; IR, round-trip JSON et image compilée.
void test_nat() {
    using enum fw::Code;
    expect_code("egress { policy drop; masquerade; snat to 203.0.113.7; }", NatConflict);
    expect_code("egress { policy drop; masquerade; masquerade; }", NatConflict);
    expect_code("ingress { policy drop; masquerade; }", NatNotEgress);
    expect_code("ingress { policy drop; snat to 203.0.113.7; }", NatNotEgress);
    // `masquerade` = adresse courante de l'interface : une interface est requise.
    expect_code("egress { policy drop; masquerade; }", NatNoInterface);
    // `snat to` : IPv4 seulement en v1 (10.2).
    expect_code("egress on \"eth0\" { policy drop; snat to 2001:db8::1; }", NatInvalidAddress);

    {
        auto p = fw::parser::parse_string(R"(
            egress on "eth0" { policy drop; masquerade; }
            egress on "eth1" { policy drop; snat to 203.0.113.7; }
            egress { policy drop; }
        )", "n.fw");
        auto r = fw::sema::resolve(p.file);
        expect(!p.diags.has_errors(), "NAT : aucune erreur attendue");
        if (p.diags.has_errors())
            dump(p.diags);
        const auto& ch = r.config.chains;
        // Les chaînes sont ordonnées par nom (anonymes `egress@iface`) :
        // on repère les nôtres par interface, pas par position.
        const auto by_iface = [&](std::string_view iface) -> const fw::ir::Chain* {
            for (const auto& c : ch)
                if (c.iface == iface)
                    return &c;
            return nullptr;
        };
        const auto* e0 = by_iface("eth0");
        const auto* e1 = by_iface("eth1");
        const auto* none = by_iface("");
        expect(e0 && e1 && none, "trois chaînes");
        using fw::ir::NatKind;
        expect(e0 && e0->nat.kind == NatKind::Masquerade, "masquerade dans l'IR");
        expect(e1 && e1->nat.kind == NatKind::Snat && e1->nat.address &&
                   e1->nat.address->to_string() == "203.0.113.7",
               "snat + adresse dans l'IR");
        expect(none && none->nat.kind == NatKind::None, "chaîne sans clause NAT : kind none");

        // Round-trip JSON (3.4 : le rollback redéploie l'IR stocké) — le NAT
        // doit y survivre, sinon un rollback désarmerait le SNAT.
        const auto back = fw::ir::from_json(fw::ir::to_json(r.config));
        expect(back && e0 && e1 && back->chains.size() == ch.size() &&
                   back->chains.at(0).nat == ch[0].nat && back->chains.at(1).nat == ch[1].nat,
               "NAT survit au round-trip JSON");

        // Compilé (ABI v9) : nat_kind par chaîne ; nat_ip porté par snat —
        // masquerade le reçoit du loader au déploiement (netlink), jamais ici.
        const auto img = fw::compiler::compile(r.config);
        expect(img.chains.size() == 3, "une image par chaîne");
        // Même ordre que les chaînes IR (img.chains[i] ↔ r.config.chains[i]).
        std::size_t i_masq = 0, i_snat = 0, i_none = 0;
        for (std::size_t i = 0; i < img.chains.size() && i < ch.size(); ++i) {
            if (ch[i].iface == "eth0") i_masq = i;
            if (ch[i].iface == "eth1") i_snat = i;
            if (ch[i].iface.empty()) i_none = i;
        }
        expect(img.chains[i_masq].value.nat_kind == LFW_NAT_MASQUERADE, "nat_kind compilé = masquerade");
        expect(img.chains[i_masq].value.nat_ip[0] == 0 && img.chains[i_masq].value.nat_ip[3] == 0,
               "masquerade : pas d'adresse figée à la compilation");
        expect(img.chains[i_snat].value.nat_kind == LFW_NAT_SNAT, "nat_kind compilé = snat");
        expect(img.chains[i_snat].value.nat_ip[0] == 203 && img.chains[i_snat].value.nat_ip[1] == 0 &&
                   img.chains[i_snat].value.nat_ip[2] == 113 && img.chains[i_snat].value.nat_ip[3] == 7,
               "nat_ip : 203.0.113.7");
        expect(img.chains[i_none].value.nat_kind == LFW_NAT_NONE, "chaîne sans NAT : kind none");
    }
}

// Regression tests for the review fixes (log_event_json reject, VLAN sema
// bounds & dynamic-set rejection, Luau QinQ / IPv6 EH / TCP doff / NaN-Inf
// handling, and static set metadata in SlowPathSnapshot).
void test_review_fixes() {
    // 1. log_event_json emits "reject" for LFW_REJECT (3), not "inspect".
    {
        fw::daemon::LogEvent ev{};
        ev.verdict = LFW_REJECT;
        ev.rule = "block-telnet";
        const auto v = fw::json::parse(fw::daemon::log_event_json(ev));
        expect(v && (*v)["verdict"].as_string() == "reject", "log_event_json encodes LFW_REJECT as 'reject'");
    }

    // 2. VLAN matcher rejects dynamic sets and out-of-range VIDs (> 4094).
    {
        using enum fw::Code;
        expect_code(R"(
            set dyn_vids = { 10, 20 } dynamic;
            ingress { policy drop; rule "v" allow vlan dyn_vids; }
        )", SetKindMismatch);
        expect_code(R"(
            ingress { policy drop; rule "v" allow vlan { 10, 5000 }; }
        )", InvalidPort);
        expect_code(R"(
            set big_vids = { 10, 4095 };
            ingress { policy drop; rule "v" allow vlan big_vids; }
        )", InvalidPort);
    }

    // 3. Luau Inspector: QinQ (802.1ad + 802.1Q), IPv6 extension header walk,
    //    TCP doff=0 clamping, and NaN/Inf/negative guards in fw.log / fw.set.
    {
        fw::Diagnostics d;
        auto sc = fw::luau::load_source(R"(
            --!strict
            function check_qinq(pkt)
                return pkt.eth ~= nil and pkt.eth.vlan == 100 and pkt.eth.cvlan == 200
                    and pkt.ip ~= nil and pkt.ip.src == "10.1.2.3"
                    and pkt.tcp ~= nil and pkt.tcp.dport == 443
            end
            function check_v6eh(pkt)
                return pkt.ip ~= nil and pkt.ip.proto == "tcp"
                    and pkt.tcp ~= nil and pkt.tcp.dport == 8443
            end
            function check_doff0(pkt)
                return pkt.tcp ~= nil and buffer.len(pkt.body) == 0
            end
            function check_nan_log(pkt)
                fw.log("info", "bad", { x = 0/0 })
                return false
            end
            function check_neg_ttl(pkt)
                fw.set("s"):add("10.0.0.1", -5)
                return false
            end
        )", "review.luau", d);
        expect(sc.has_value() && !d.has_errors(), "review.luau compiles");
        if (sc) {
            fw::luau::Inspector ins(*sc);
            ins.on_log = [](std::uint8_t, const std::string&, const std::string&) {};
            ins.on_set_op = [](const std::string&, std::uint8_t, const std::string&, std::uint64_t)
                -> std::expected<bool, std::string> { return true; };

            // QinQ Ethernet + 802.1ad (VID 100) + 802.1Q (VID 200) + IPv4 (10.1.2.3 -> 10.4.5.6) + TCP dport 443.
            std::vector<std::uint8_t> qinq(14 + 8 + 20 + 20, 0);
            qinq[12] = 0x88; qinq[13] = 0xA8; // 802.1ad
            qinq[14] = 0x00; qinq[15] = 100;  // outer VID 100
            qinq[16] = 0x81; qinq[17] = 0x00; // 802.1Q
            qinq[18] = 0x00; qinq[19] = 200;  // inner C-VID 200
            qinq[20] = 0x08; qinq[21] = 0x00; // IPv4
            qinq[22] = 0x45;                  // v4, ihl=5
            qinq[22 + 9] = 6;                 // TCP
            qinq[22 + 12] = 10; qinq[22 + 13] = 1; qinq[22 + 14] = 2; qinq[22 + 15] = 3;
            qinq[22 + 16] = 10; qinq[22 + 17] = 4; qinq[22 + 18] = 5; qinq[22 + 19] = 6;
            qinq[42 + 2] = 0x01; qinq[42 + 3] = 0xBB; // dport 443
            qinq[42 + 12] = 0x50;                     // doff = 5
            const auto vq = ins.call({.rule = "check_qinq", .frame = qinq, .ip_len = 40});
            expect(vq.drop == true && vq.error.empty(), "Luau parses QinQ + IPv4 + TCP");

            // IPv6 + Hop-by-Hop (8 bytes) + TCP dport 8443.
            std::vector<std::uint8_t> v6eh(14 + 40 + 8 + 20, 0);
            v6eh[12] = 0x86; v6eh[13] = 0xDD; // IPv6
            v6eh[14] = 0x60;
            v6eh[14 + 6] = 0;                 // nexthdr = HOPOPTS
            v6eh[54 + 0] = 6;                 // HOPOPTS next = TCP
            v6eh[54 + 1] = 0;                 // len = (0+1)*8 = 8
            v6eh[62 + 2] = 0x20; v6eh[62 + 3] = 0xFB; // dport 8443
            v6eh[62 + 12] = 0x50;
            const auto vv6 = ins.call({.rule = "check_v6eh", .frame = v6eh, .ip_len = 68});
            expect(vv6.drop == true && vv6.error.empty(), "Luau walks IPv6 extension headers to TCP");

            // TCP with malformed doff=0 must clamp payload past the 20-byte TCP header.
            std::vector<std::uint8_t> doff0(14 + 20 + 20, 0);
            doff0[12] = 0x08; doff0[13] = 0x00;
            doff0[14] = 0x45; doff0[14 + 9] = 6;
            doff0[34 + 12] = 0x00; // doff = 0
            const auto vd0 = ins.call({.rule = "check_doff0", .frame = doff0, .ip_len = 40});
            expect(vd0.drop == true && vd0.error.empty(), "Luau clamps TCP doff < 5");

            // NaN in fw.log and negative TTL in fw.set must raise Luau errors cleanly (no UB).
            const auto vnan = ins.call({.rule = "check_nan_log", .frame = doff0, .ip_len = 40});
            expect(!vnan.drop && !vnan.error.empty(), "fw.log rejects NaN cleanly");
            const auto vneg = ins.call({.rule = "check_neg_ttl", .frame = doff0, .ip_len = 40});
            expect(!vneg.drop && !vneg.error.empty(), "fw.set:add rejects negative TTL cleanly");
        }
    }

    // 4. SlowPathSnapshot keeps static set elements so fw.set(static):contains() can evaluate them.
    {
        const auto dir = fs::temp_directory_path() / std::format("lfwall-snap-static-{}", ::getpid());
        fs::remove_all(dir);
        auto p = fw::parser::parse_string(R"(
            set office = { 10.0.0.0/8 };
            set web_ports = { 80, 443 };
            ingress { policy drop; rule "r" allow tcp from office dport web_ports; }
        )", "s.fw");
        auto r = fw::sema::resolve(p.file);
        fw::daemon::Store st(dir);
        auto rev = st.add(fw::daemon::LoadRequest{.file = "s.fw"}, r.config);
        expect(rev.has_value(), "snapshot static test revision saved");
        if (rev) {
            fw::daemon::State state{.active = rev->number, .generation = 0};
            expect(st.save(state).has_value(), "snapshot static test state saved");
            std::string warn;
            auto snap = fw::daemon::build_snapshot(1, st, warn);
            expect(snap.has_value(), "snapshot static test built");
            if (snap) {
                const auto it_c = (*snap)->sets.find("office");
                const auto it_p = (*snap)->sets.find("web_ports");
                expect(it_c != (*snap)->sets.end() && !it_c->second.dynamic && it_c->second.cidrs.size() == 1,
                       "static CIDR set preserved in SlowPathSnapshot");
                expect(it_p != (*snap)->sets.end() && !it_p->second.dynamic && it_p->second.ports.size() == 2,
                       "static port set preserved in SlowPathSnapshot");
            }
        }
        fs::remove_all(dir);
    }
}

// P1: route compilation (LPM fast path with first-match shadowing, policy-route
// LRU cacheability, and volatile/dynamic-set fallback).
void test_route_accel() {
    const auto compile_str = [](std::string_view src) {
        auto p = fw::parser::parse_string(src, "routes.fw");
        expect(!p.diags.has_errors(), "route accel test parses cleanly");
        auto r = fw::sema::resolve(p.file);
        expect(!r.diags.has_errors(), "route accel test resolves cleanly");
        return fw::compiler::compile(r.config);
    };

    // 1. Host firewall mode (0 routes): count == 0, lpm_only == 0, cacheable == 0.
    {
        const auto img = compile_str(R"(ingress { policy drop; })");
        expect(img.route_meta.count == 0 && img.route_meta.lpm_only == 0 && img.route_meta.cacheable == 0,
               "0 routes: route_meta flags all zero");
        expect(img.route_lpm.empty(), "0 routes: route_lpm empty");
    }

    // 2. Pure dst-CIDR routes (specific before broad): both prefixes kept in LPM.
    {
        const auto img = compile_str(R"(
            route "narrow" to 10.78.0.0/24 via "eth1";
            route "broad"  to 10.0.0.0/8   via "eth2";
            route "v6"     to fd78::/64    via "eth1";
            ingress { policy allow; }
        )");
        expect(img.route_meta.count == 3 && img.route_meta.lpm_only == 1 && img.route_meta.cacheable == 0,
               "pure dst-CIDR routeset compiles to lpm_only=1");
        expect(img.route_lpm.size() == 3, "specific-before-broad keeps all 3 LPM entries");
    }

    // 3. Broad before specific: narrower prefix is shadowed -> omitted from LPM
    //    so LPM longest-prefix lookup produces exact DSL first-match order!
    {
        const auto img = compile_str(R"(
            route "broad"  to 10.0.0.0/8   via "eth1";
            route "narrow" to 10.78.0.0/24 via "eth2";
            route "other"  to 192.168.0.0/16 via "eth3";
            ingress { policy allow; }
        )");
        expect(img.route_meta.count == 3 && img.route_meta.lpm_only == 1,
               "broad-before-specific still compiles to lpm_only=1");
        expect(img.route_lpm.size() == 2,
               "shadowed narrower /24 omitted so LPM preserves first-match order");
        expect(img.route_lpm.size() == 2 && img.route_lpm[0].second == 0 && img.route_lpm[1].second == 2,
               "remaining LPM entries point to route indices 0 (broad) and 2 (other)");
    }

    // 4. Catch-all route (`route "def" via "eth0";`): emits 0.0.0.0/0 and ::/0.
    {
        const auto img = compile_str(R"(
            route "local" to 10.78.0.0/24 via "eth1";
            route "def"   via "eth0";
            ingress { policy allow; }
        )");
        expect(img.route_meta.lpm_only == 1 && img.route_lpm.size() == 3,
               "default route emits IPv4 0.0.0.0/0 and IPv6 ::/0 alongside specific prefix");
    }

    // 5. Policy route (from/dport/in_ifaces): not LPM, but cacheable in LRU!
    {
        const auto img = compile_str(R"(
            route "web" from 10.77.0.0/24 to 10.78.0.0/24 tcp dport 443 via "eth1";
            ingress { policy allow; }
        )");
        expect(img.route_meta.count == 1 && img.route_meta.lpm_only == 0 && img.route_meta.cacheable == 1,
               "policy route uses LRU route cache (lpm_only=0, cacheable=1)");
        expect(img.route_lpm.empty(), "policy route emits no LPM entries");
    }

    // 6. Volatile / dynamic-set route: neither LPM nor cacheable (always scans exact count).
    {
        const auto img = compile_str(R"(
            set dyn_dst = {} dynamic;
            route "dyn" to dyn_dst via "eth1";
            ingress { policy allow; }
        )");
        expect(img.route_meta.count == 1 && img.route_meta.lpm_only == 0 && img.route_meta.cacheable == 0,
               "dynamic-set route disables LRU route cache (cacheable=0)");
    }
    {
        const auto img = compile_str(R"(
            route "small" to 10.78.0.0/24 len 0..100 via "eth1";
            ingress { policy allow; }
        )");
        expect(img.route_meta.count == 1 && img.route_meta.lpm_only == 0 && img.route_meta.cacheable == 0,
               "len-dependent route disables LRU route cache (cacheable=0)");
    }
}

// M7.1 / M7.2: configurable conntrack timeouts (SPEC 10.4) & `lfwall flows` protocol.
void test_ct_timeouts_and_flows() {
    using enum fw::Code;

    // 1. Sema rejections: `with timeout` on non-allow, 0s duration, duplicate `ct timeouts`, unknown key.
    expect_code(R"(ingress { policy drop; rule "x" drop tcp dport 80 with timeout 10s; })", ModifierInvalid);
    expect_code(R"(ingress { policy drop with timeout 10s; })", ModifierInvalid);
    expect_code(R"(ingress { policy drop; rule "x" allow tcp dport 80 with timeout 0s; })", InvalidDuration);
    expect_code(R"(
        ct timeouts { udp 30s; }
        ct timeouts { icmp 10s; }
        ingress { policy drop; }
    )", PolicyDuplicate);
    expect_code(R"(
        ct timeouts { bogus 10s; }
        ingress { policy drop; }
    )", ModifierInvalid);

    // 2. Full parse -> sema -> IR JSON round-trip -> compile.
    {
        auto p = fw::parser::parse_string(R"(
            ct timeouts {
                default 120s;
                tcp new 15s;
                tcp established 600s;
                tcp closing 20s;
                udp 45s;
                icmp 25s;
            }
            ingress {
                policy allow with timeout 90s;
                rule "short" allow udp dport 53 with timeout 5s;
            }
        )", "ct.fw");
        expect(!p.diags.has_errors(), "ct timeouts parses cleanly");
        auto r = fw::sema::resolve(p.file);
        expect(!r.diags.has_errors(), "ct timeouts resolves cleanly");

        const auto& ct = r.config.ct_timeouts;
        expect(ct.default_s == 120 && ct.tcp_new_s == 15 && ct.tcp_established_s == 600 &&
                   ct.tcp_closing_s == 20 && ct.udp_s == 45 && ct.icmp_s == 25,
               "IR stores all global ct timeouts");
        expect(r.config.chains.size() == 1 && r.config.chains[0].policy.mods.timeout_s == 90 &&
                   r.config.chains[0].rules.size() == 1 && r.config.chains[0].rules[0].mods.timeout_s == 5,
               "IR stores per-policy and per-rule timeout_s");

        // JSON round-trip preserves ct_timeouts and timeout_s for rollback.
        const auto back = fw::ir::from_json(fw::ir::to_json(r.config));
        expect(back && back->ct_timeouts == ct && back->chains[0].policy.mods.timeout_s == 90 &&
                   back->chains[0].rules[0].mods.timeout_s == 5,
               "ct_timeouts and per-rule timeout_s survive IR JSON round-trip");

        // MapImage compilation.
        const auto img = fw::compiler::compile(r.config);
        constexpr lfw_u64 sec = 1'000'000'000ull;
        expect(img.ct_timeouts.tcp_new_ns == 15 * sec && img.ct_timeouts.tcp_established_ns == 600 * sec &&
                   img.ct_timeouts.tcp_closing_ns == 20 * sec && img.ct_timeouts.udp_ns == 45 * sec &&
                   img.ct_timeouts.icmp_ns == 25 * sec && img.ct_timeouts.other_ns == 120 * sec,
               "MapImage compiles global ct_timeouts to nanoseconds");
        expect(img.chains.size() == 1 && img.chains[0].value.policy_timeout_s == 90,
               "MapImage compiles policy_timeout_s");
        expect(img.entries.size() == 1 && img.entries[0].timeout_s == 5,
               "MapImage compiles per-rule timeout_s");
    }

    // 3. Control protocol round-trip for Cmd::Flows.
    {
        fw::daemon::Request req;
        req.cmd = fw::daemon::Cmd::Flows;
        req.json = true;
        req.nat_only = true;
        req.filter_proto = "tcp";
        const auto enc = fw::daemon::encode_request(req);
        const auto dec = fw::daemon::decode_request(enc);
        expect(dec && dec->cmd == fw::daemon::Cmd::Flows && dec->json && dec->nat_only &&
                   dec->filter_proto == "tcp",
               "Cmd::Flows encodes and decodes cleanly");
    }
}

void test_dyn_set_persistence() {
    const auto dir = fs::temp_directory_path() / std::format("lfwall-dynset-persist-{}", ::getpid());
    fs::remove_all(dir);
    fw::daemon::Store st(dir);

    // 1. Add permanent + timed CIDR and port entries; canonicalize inputs.
    expect(st.dyn_set_add("blocked", fw::ir::SetKind::Cidr, "10.0.0.5", std::nullopt).has_value(),
           "dyn_set_add permanent CIDR");
    expect(st.dyn_set_add("blocked", fw::ir::SetKind::Cidr, "10.0.0.6/32", std::chrono::seconds{60}).has_value(),
           "dyn_set_add timed CIDR");
    expect(st.dyn_set_add("ports", fw::ir::SetKind::Port, "00443", std::nullopt).has_value(),
           "dyn_set_add canonical port");

    auto loaded = st.dyn_sets();
    expect(loaded.has_value() && loaded->size() == 2, "dyn_sets round-trips two sets");
    if (loaded) {
        const auto& b = loaded->at("blocked");
        expect(b.size() == 2 && b[0].elem == "10.0.0.5/32" && b[0].expires_at == 0 && b[1].elem == "10.0.0.6/32" &&
                   b[1].expires_at > 0,
               "CIDRs canonicalized with permanent and timed expiry");
        const auto& p = loaded->at("ports");
        expect(p.size() == 1 && p[0].elem == "443" && p[0].expires_at == 0, "port canonicalized");
    }

    // 2. Removing using non-canonical form matches canonical persisted entry.
    expect(st.dyn_set_remove("blocked", fw::ir::SetKind::Cidr, "10.0.0.5/32").has_value(),
           "dyn_set_remove canonical match");
    loaded = st.dyn_sets();
    expect(loaded && loaded->at("blocked").size() == 1 && loaded->at("blocked")[0].elem == "10.0.0.6/32",
           "only remaining entry persists after remove");

    // 3. Upsert replaces TTL and prunes already-expired entries.
    {
        fw::daemon::DynSetMap raw;
        raw["blocked"].push_back({.elem = "10.0.0.9/32", .expires_at = 1}); // long expired
        raw["blocked"].push_back({.elem = "10.0.0.6/32", .expires_at = 0});
        expect(st.save_dyn_sets(raw).has_value(), "save raw expired entry");
        expect(st.dyn_set_add("blocked", fw::ir::SetKind::Cidr, "10.0.0.7", std::nullopt).has_value(),
               "add prunes expired entries");
        loaded = st.dyn_sets();
        expect(loaded && loaded->at("blocked").size() == 2, "expired entry pruned on next add");
    }

    // 4. Flush removes the set cleanly from dyn_sets.json.
    expect(st.dyn_set_flush("blocked").has_value(), "dyn_set_flush succeeds");
    loaded = st.dyn_sets();
    expect(loaded && !loaded->contains("blocked"), "flushed set absent after reload");

    fs::remove_all(dir);
}

void test_domain_sets() {
    // 1. Domain validation, normalization, and element parsing.
    expect(fw::daemon::is_valid_domain("api.example.com"), "valid domain accepted");
    expect(fw::daemon::is_valid_domain("CDN.Example.COM."), "uppercase + trailing dot accepted");
    expect(!fw::daemon::is_valid_domain(""), "empty domain rejected");
    expect(!fw::daemon::is_valid_domain("-bad.example"), "leading hyphen rejected");
    expect(!fw::daemon::is_valid_domain("bad..example"), "empty label rejected");
    expect(!fw::daemon::is_valid_domain("bad host/1"), "space/slash rejected");
    expect(fw::daemon::parse_domain_elem("domain:API.Example.Org.") == "api.example.org",
           "parse_domain_elem normalizes host");
    expect(!fw::daemon::parse_domain_elem("10.0.0.1/32").has_value(), "CIDR is not a domain elem");
    expect(fw::daemon::canonicalize_dyn_elem(fw::ir::SetKind::Cidr, "DOMAIN:CDN.Test.") == "domain:cdn.test",
           "canonicalize_dyn_elem normalizes domain:");

    // 2. DSL grammar + sema + IR JSON round-trip for all SPEC 10.3 forms.
    {
        auto p = fw::parser::parse_string(R"(
            set allow_domains dynamic;
            set cdn = { domain "CDN.Example.Com" };
            ingress {
                policy drop;
                rule "named" allow to cdn tcp dport 443;
                rule "dyn" allow from allow_domains;
                rule "inline" allow to domain "api.example.com" tcp dport 443;
            }
        )", "dom.fw");
        expect(!p.diags.has_errors(), "domain sets DSL parses cleanly");
        auto r = fw::sema::resolve(p.file);
        expect(!r.diags.has_errors(), "domain sets resolve cleanly");

        const auto* s_dyn = r.config.find_set("allow_domains");
        const auto* s_cdn = r.config.find_set("cdn");
        const auto* s_inline = r.config.find_set("__domain_api.example.com");
        expect(s_dyn && s_dyn->dynamic && s_dyn->kind == fw::ir::SetKind::Cidr,
               "set allow_domains dynamic resolves as dynamic CIDR set");
        expect(s_cdn && s_cdn->dynamic && s_cdn->domains.size() == 1 && s_cdn->domains[0] == "cdn.example.com",
               "set with domain literal promotes to dynamic CIDR set with normalized domain");
        expect(s_inline && s_inline->dynamic && s_inline->domains.size() == 1 &&
                   s_inline->domains[0] == "api.example.com",
               "inline `to domain \"...\"` desugars to anonymous dynamic CIDR set");

        const auto back = fw::ir::from_json(fw::ir::to_json(r.config));
        expect(back.has_value(), "IR with domains round-trips through JSON");
        if (back) {
            const auto* b_cdn = back->find_set("cdn");
            expect(b_cdn && b_cdn->domains == s_cdn->domains, "domains preserved across IR JSON round-trip");
        }

        const auto img = fw::compiler::compile(r.config);
        expect(img.dynamic_ids.contains("allow_domains") && img.dynamic_ids.contains("cdn") &&
                   img.dynamic_ids.contains("__domain_api.example.com"),
               "compiler allocates dynamic IDs for all domain sets");
    }

    // 3. Invalid domain in DSL is rejected by sema.
    {
        auto p = fw::parser::parse_string(R"(
            ingress { policy drop; rule "bad" allow to domain "not a valid/host"; }
        )", "bad_dom.fw");
        auto r = fw::sema::resolve(p.file);
        expect(r.diags.has_errors(), "invalid domain in rule rejected by sema");
    }

    // 4. Audit regressions: M7 (with comment), M8 (icmp type 8), M9 (CIDR host bits warn),
    //    M12 (worker SetOp TTL cap), and `with log, log rate`.
    {
        auto p = fw::parser::parse_string(R"(
            ingress {
                policy drop;
                rule "c" allow icmp type 8 with comment "echo-ping", log, log rate 10/s;
                rule "hb" allow from 10.0.1.7/8;
            }
        )", "audit_fixes.fw");
        expect(!p.diags.has_errors(), "M7/M8/log+log-rate parses cleanly without errors");
        expect(std::ranges::any_of(p.diags.all(), [](const auto& d) { return d.code == fw::Code::WarnCidrHostBits; }),
               "M9 warns on CIDR with non-zero host bits");
        auto r = fw::sema::resolve(p.file);
        expect(!r.diags.has_errors(), "M7/M8 resolves cleanly");
        expect(r.config.chains.size() == 1 && r.config.chains[0].rules.size() == 2 &&
                   r.config.chains[0].rules[0].mods.comment == "echo-ping" &&
                   r.config.chains[0].rules[0].dnf[0].icmp &&
                   r.config.chains[0].rules[0].dnf[0].icmp->value.type == 8,
               "M7 comment preserved in IR and M8 numeric icmp type 8 resolved");

        // M12: SetOpMsg with >10y TTL rejected at decode.
        fw::daemon::SetOpMsg bad_ttl{.req_id = 1, .action = 1, .set = "s", .elem = "10.0.0.1",
                                     .timeout_s = 100ull * 365 * 86400};
        const auto enc = fw::daemon::encode(bad_ttl);
        expect(enc.has_value(), "encode SetOpMsg");
        if (enc) {
            const auto body = std::span<const std::uint8_t>{*enc}.subspan(5);
            expect(!fw::daemon::decode_setop(body).has_value(), "M12 decode_setop rejects >10y TTL");
        }

        // O4: dynamic set IDs are deterministic by name+kind and invariant under reordering/deletion.
        auto pa = fw::parser::parse_string(R"(
            set alpha dynamic;
            set beta dynamic;
            ingress { policy drop; rule "a" allow from alpha; rule "b" allow from beta; }
        )", "order1.fw");
        auto pb = fw::parser::parse_string(R"(
            set gamma dynamic;
            set beta dynamic;
            ingress { policy drop; rule "g" allow from gamma; rule "b" allow from beta; }
        )", "order2.fw");
        auto ra = fw::sema::resolve(pa.file);
        auto rb = fw::sema::resolve(pb.file);
        const auto imga = fw::compiler::compile(ra.config);
        const auto imgb = fw::compiler::compile(rb.config);
        expect(imga.dynamic_ids.at("beta") == imgb.dynamic_ids.at("beta"),
               "O4 dynamic set ID for 'beta' stays identical when other sets are deleted/added");
        expect(imga.dynamic_ids.at("alpha") != imgb.dynamic_ids.at("gamma"),
               "O4 newly added set 'gamma' does not alias deleted set 'alpha'");

        // O52: Set::size() includes domains.
        fw::ir::Set dom_set{.name = "d", .kind = fw::ir::SetKind::Cidr, .dynamic = true,
                            .domains = {"a.example", "b.example"}};
        expect(dom_set.size() == 2, "O52 Set::size() counts domains");

        // O44: log_event_json emits rule comment when present.
        fw::daemon::LogEvent le{.rule = "c", .comment = "echo-ping"};
        expect(fw::daemon::log_event_json(le).contains("\"comment\":\"echo-ping\""),
               "O44 log_event_json includes non-empty comment");
    }
}

// M7.5 (SPEC 10.5): CanaryState JSON persistence, prune protection, control
// codec round-trip for load --only / promote / abort, and Service fail-closed guards.
void test_canary() {
    const auto dir = fs::temp_directory_path() / std::format("lfwall-canary-test-{}", ::getpid());
    fs::remove_all(dir);
    fw::daemon::Store st(dir);

    auto p1 = fw::parser::parse_string(R"(ingress { policy drop; rule "prod_r" allow tcp dport 80; })", "prod.fw");
    auto p2 = fw::parser::parse_string(R"(ingress { policy drop; rule "canary_r" allow tcp dport 443; })", "canary.fw");
    const auto cfg1 = fw::sema::resolve(p1.file).config;
    const auto cfg2 = fw::sema::resolve(p2.file).config;

    const auto r1 = st.add({.file = "/etc/lfwall/prod.fw"}, cfg1);
    const auto r2 = st.add({.file = "/etc/lfwall/canary.fw", .root = "canary_root", .offload = false}, cfg2);
    expect(r1 && r2 && r1->number == 1 && r2->number == 2, "canary test revisions stored");

    // 1. CanaryState JSON round-trip.
    {
        fw::daemon::State s;
        s.active = 1;
        s.generation = 0;
        s.slots = {1, 2};
        s.last = fw::daemon::LoadRequest{.file = "/etc/lfwall/prod.fw"};
        s.canary = fw::daemon::CanaryState{
            .revision = 2,
            .generation = 1,
            .ifaces = {"eth0", "eth1"},
            .request = {.file = "/etc/lfwall/canary.fw", .root = "canary_root", .routeset = "rs1",
                        .script = "/etc/lfwall/canary.luau", .offload = false},
        };
        expect(st.save(s).has_value(), "save state with CanaryState");
        const auto back = st.state();
        expect(back.has_value() && back->canary.has_value(), "reload state with CanaryState");
        if (back && back->canary) {
            const auto& c = *back->canary;
            expect(c.revision == 2 && c.generation == 1, "CanaryState revision and generation preserved");
            expect(c.ifaces == std::vector<std::string>{"eth0", "eth1"}, "CanaryState ifaces preserved");
            expect(c.request.file == "/etc/lfwall/canary.fw" && c.request.root == "canary_root" &&
                       c.request.routeset == "rs1" && c.request.script == "/etc/lfwall/canary.luau" &&
                       !c.request.offload,
                   "CanaryState LoadRequest preserved");
        }
    }

    // 2. Backwards compatibility: state.json without "canary" field loads cleanly with nullopt.
    {
        const auto legacy = dir / "legacy";
        fs::create_directories(legacy);
        {
            std::ofstream f(legacy / "state.json");
            f << R"({"schema":1,"active":1,"generation":0,"slots":[1,0],"last":null,"extra_rulesets":[],"extra_routesets":[]})";
        }
        fw::daemon::Store lst(legacy);
        const auto back = lst.state();
        expect(back.has_value() && back->active == 1 && !back->canary.has_value(),
               "legacy state.json without canary field deserializes to nullopt");
    }

    // 3. Store::prune protects canary->revision even if not passed in protect span.
    {
        const auto r3 = st.add({.file = "/etc/lfwall/p3.fw"}, cfg1);
        const auto r4 = st.add({.file = "/etc/lfwall/p4.fw"}, cfg1);
        expect(r3 && r4, "extra revisions added for prune test");
        st.prune(1, {});
        const auto kept = st.revisions();
        expect(std::ranges::contains(kept, std::uint32_t{2}), "Store::prune protects canary->revision");
        expect(!std::ranges::contains(kept, std::uint32_t{1}), "Store::prune removes unprotected old revision");
    }

    // 4. Control codec round-trip for load --only, promote, abort.
    {
        fw::daemon::Request load_only;
        load_only.cmd = fw::daemon::Cmd::Load;
        load_only.load = {.file = "/etc/lfwall/rules.fw", .root = "prod", .offload = false};
        load_only.only_ifaces = {"eth0", "tun0"};
        const auto dec_load = fw::daemon::decode_request(fw::daemon::encode_request(load_only));
        expect(dec_load && dec_load->cmd == fw::daemon::Cmd::Load &&
                   dec_load->load.file == "/etc/lfwall/rules.fw" &&
                   dec_load->only_ifaces == std::vector<std::string>{"eth0", "tun0"},
               "Cmd::Load with only_ifaces round-trips cleanly");

        fw::daemon::Request prom{.cmd = fw::daemon::Cmd::Promote};
        const auto dec_prom = fw::daemon::decode_request(fw::daemon::encode_request(prom));
        expect(dec_prom && dec_prom->cmd == fw::daemon::Cmd::Promote, "Cmd::Promote round-trips cleanly");

        fw::daemon::Request ab{.cmd = fw::daemon::Cmd::Abort};
        const auto dec_ab = fw::daemon::decode_request(fw::daemon::encode_request(ab));
        expect(dec_ab && dec_ab->cmd == fw::daemon::Cmd::Abort, "Cmd::Abort round-trips cleanly");
    }

    // 5. Service fail-closed guards & status --json "canary" field.
    {
        const auto sdir = dir / "svc";
        fw::daemon::Store sst(sdir);
        const auto sr1 = sst.add({.file = "/etc/lfwall/prod.fw"}, cfg1);
        const auto sr2 = sst.add({.file = "/etc/lfwall/canary.fw"}, cfg2);
        expect(sr1 && sr2, "service guard revisions stored");

        fw::daemon::Service svc({.state_dir = sdir, .pin_dir = dir / "pins"});
        {
            fw::daemon::Output o;
            expect(svc.promote(o) != 0 && o.err.contains("aucun canary actif"),
                   "promote fails when no canary is active");
        }
        {
            fw::daemon::Output o;
            expect(svc.abort_canary(o) != 0 && o.err.contains("aucun canary actif"),
                   "abort fails when no canary is active");
        }
        {
            fw::daemon::Output o;
            expect(svc.status(true, o) == 0, "status --json succeeds without canary");
            const auto v = fw::json::parse(o.out);
            expect(v && v->find("canary") && v->find("canary")->is_null(), "status --json emits canary: null");
        }
        {
            fw::daemon::Output o;
            expect(svc.stats(true, o, true) != 0 && o.err.contains("mutuellement exclusifs"),
                   "stats rejects --json and --prom together");
        }
        {
            fw::daemon::Output o;
            (void)svc.stats(false, o, true);
            expect(!o.err.contains("mutuellement exclusifs"),
                   "stats --prom without --json passes mutual-exclusion guard");
        }

        // Activate canary state on disk and verify fail-closed rejection + status JSON.
        fw::daemon::State active_canary{
            .active = sr1->number,
            .generation = 0,
            .slots = {sr1->number, sr2->number},
            .last = fw::daemon::LoadRequest{.file = "/etc/lfwall/prod.fw"},
            .canary = fw::daemon::CanaryState{.revision = sr2->number, .generation = 1, .ifaces = {"lo"},
                                              .request = {.file = "/etc/lfwall/canary.fw"}},
        };
        expect(sst.save(active_canary).has_value(), "save active canary state");

        {
            fw::daemon::Output o;
            expect(svc.load({.file = "/etc/lfwall/prod.fw"}, false, false, o) != 0 && o.err.contains("canary actif"),
                   "load rejected while canary active");
        }
        {
            fw::daemon::Output o;
            expect(svc.load({.file = "/etc/lfwall/prod.fw"}, false, false, o, {"lo"}) != 0 &&
                       o.err.contains("canary actif"),
                   "load --only rejected while canary active");
        }
        {
            fw::daemon::Output o;
            expect(svc.reload(o) != 0 && o.err.contains("canary actif"), "reload rejected while canary active");
        }
        {
            fw::daemon::Output o;
            expect(svc.rollback(std::nullopt, o) != 0 && o.err.contains("canary actif"),
                   "rollback rejected while canary active");
        }
        {
            fw::daemon::Output o;
            expect(svc.status(true, o) == 0, "status --json succeeds with active canary");
            const auto v = fw::json::parse(o.out);
            const auto* c = v ? v->find("canary") : nullptr;
            expect(c && c->is_object() && (*c)["revision"].as_int() == sr2->number &&
                       (*c)["generation"].as_int() == 1 && (*c)["ifaces"].is_array() &&
                       (*c)["ifaces"].as_array().size() == 1 && (*c)["ifaces"].as_array()[0].as_string() == "lo",
                   "status --json exposes active canary {revision, generation, ifaces}");
        }

        // 6. SlowPath snapshot builds canary overlay from active canary state.
        {
            std::string warn;
            const auto snap = fw::daemon::build_snapshot(7, sst, warn);
            expect(snap.has_value() && (*snap)->canary_revision == sr2->number &&
                       !(*snap)->canary_ifindices.empty() && !(*snap)->canary_rules.empty() &&
                       !(*snap)->canary_chains.empty(),
                   "build_snapshot populates canary overlay");
        }
    }

    fs::remove_all(dir);
}

} // namespace

int main() {
    const std::vector<std::pair<std::string_view, std::function<void()>>> tests{
        {"golden", test_golden},
        {"héritage", test_inheritance},
        {"racines additionnelles", test_extra_roots},
        {"erreurs de syntaxe", test_syntax_errors},
        {"erreurs sémantiques", test_semantic_errors},
        {"borne de chaîne (3.8)", test_chain_bound},
        {"ids de stats (7.3)", test_stats_ids},
        {"NAT (10.2, ABI v9)", test_nat},
        {"review fixes", test_review_fixes},
        {"route accel (P1)", test_route_accel},
        {"ct timeouts & flows (M7)", test_ct_timeouts_and_flows},
        {"dyn set persistence (M7.3)", test_dyn_set_persistence},
        {"domain sets & DNS (M7.4)", test_domain_sets},
        {"canary deploy (M7.5)", test_canary},
        {"avertissements", test_warnings},
        {"macros", test_macros},
        {"luau", test_luau},
        {"worker d'inspection", test_inspect_worker},
        {"worker non privilégié", test_worker_nonprivilegie},
        {"slow path", test_slowpath},
        {"verrouillage seccomp", test_seccomp},
        {"seccomp : mapping des listes", test_seccomp_mapping},
        {"seccomp : deux niveaux", test_seccomp_deux_niveaux},
        {"ouverture de confiance", test_open_trusted},
        {"bascule de capacités", test_capabilities},
        {"compilateur + diff", test_compiler_and_diff},
        {"diagnostics", test_diagnostics},
        {"durcissement", test_hardening},
        {"état / révisions", test_store},
        {"démon parité", test_daemon_parity},
        {"sha256", test_sha256},
        {"shasums", test_shasums},
        {"vérification objet BPF", test_verify_bpf_object},
        {"audit sysctl", test_sysctl_audit},
    };
    for (const auto& [name, fn] : tests) {
        const int before = failures;
        fn();
        std::println("{} {}", failures == before ? "ok  " : "FAIL", name);
    }
    std::println("{}", failures ? std::format("{} échec(s)", failures) : std::string("tous les tests passent"));
    return failures ? 1 : 0;
}
