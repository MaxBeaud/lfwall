#pragma once

// Grammaire PEGTL du DSL (3.3).
//
// Conventions :
//  - chaque token consomme les blancs/commentaires qui le suivent (`tok<>`) ;
//  - les mots-clés sont délimités (`ascii::keyword`) : `set` ne matche pas
//    `settings`, `on` ne matche pas `on-miss` ;
//  - une instruction est une unité de récupération : un échec dans
//    l'instruction est enregistré par le contrôle (`control.hpp`), puis
//    `recover` saute jusqu'au `;` ou au bloc `{ … }` suivant (3.8 : le
//    parseur continue après une erreur) ;
//  - une seule règle `stmt` sert dans tous les blocs : la vérification de
//    placement (ex. `route` dans un `ruleset`) est faite à la construction
//    de l'AST, avec un diagnostic précis plutôt qu'une erreur de syntaxe.

#include <tao/pegtl.hpp>

#include <array>
#include <string_view>

namespace fw::parser::grammar {

namespace p = tao::pegtl;

using p::at;
using p::digit;
using p::eof;
using p::identifier_other;
using p::if_must;
using p::not_at;
using p::not_one;
using p::one;
using p::opt;
using p::plus;
using p::seq;
using p::sor;
using p::star;
using p::try_catch_return_false;
using p::until;
using p::xdigit;

// --- Blancs et commentaires ----------------------------------------------------

struct line_comment : seq<one<'#'>, star<not_one<'\n'>>> {};
struct block_comment_body : until<p::string<'*', '/'>> {};
struct block_comment : if_must<p::string<'/', '*'>, block_comment_body> {};
struct ws : star<sor<p::space, line_comment, block_comment>> {};

template <typename R>
struct tok : seq<R, ws> {};

// --- Mots-clés -----------------------------------------------------------------

#define LFWALL_KW(id, text) \
    struct kw_##id : TAO_PEGTL_KEYWORD(text) {}

LFWALL_KW(version, "version");
LFWALL_KW(include, "include");
LFWALL_KW(set, "set");
LFWALL_KW(macro, "macro");
LFWALL_KW(chain, "chain");
LFWALL_KW(ruleset, "ruleset");
LFWALL_KW(routeset, "routeset");
LFWALL_KW(route, "route");
LFWALL_KW(unroute, "unroute");
LFWALL_KW(rule, "rule");
LFWALL_KW(unrule, "unrule");
LFWALL_KW(default, "default");
LFWALL_KW(flags, "flags");
LFWALL_KW(fragment, "fragment");
LFWALL_KW(type, "type");
LFWALL_KW(code, "code");
LFWALL_KW(comment, "comment");
LFWALL_KW(extends, "extends");
LFWALL_KW(on, "on");
LFWALL_KW(via, "via");
LFWALL_KW(gateway, "gateway");
LFWALL_KW(policy, "policy");
LFWALL_KW(allow, "allow");
LFWALL_KW(drop, "drop");
LFWALL_KW(inspect, "inspect");
LFWALL_KW(reject, "reject");
LFWALL_KW(tcp_reset, "tcp-reset");
LFWALL_KW(icmp_unreachable, "icmp-unreachable");
LFWALL_KW(icmp_admin_prohibited, "icmp-admin-prohibited");
LFWALL_KW(with, "with");
LFWALL_KW(log, "log");
LFWALL_KW(rate, "rate");
LFWALL_KW(vlan, "vlan");
LFWALL_KW(cvlan, "cvlan");
LFWALL_KW(none, "none");
LFWALL_KW(counter, "counter");
LFWALL_KW(ttl, "ttl");
LFWALL_KW(on_miss, "on-miss");
LFWALL_KW(limit, "limit");
LFWALL_KW(and, "and");
LFWALL_KW(or, "or");
LFWALL_KW(not, "not");
LFWALL_KW(from, "from");
LFWALL_KW(to, "to");
LFWALL_KW(dport, "dport");
LFWALL_KW(sport, "sport");
LFWALL_KW(port, "port");
LFWALL_KW(state, "state");
LFWALL_KW(conns, "conns");
LFWALL_KW(len, "len");
LFWALL_KW(ingress, "ingress");
LFWALL_KW(egress, "egress");
LFWALL_KW(dynamic, "dynamic");
LFWALL_KW(any, "any");
LFWALL_KW(proto, "proto");
LFWALL_KW(masquerade, "masquerade");
LFWALL_KW(snat, "snat");
// Contextual keywords for SPEC 10.3/10.4 (not reserved as identifiers).
LFWALL_KW(ct, "ct");
LFWALL_KW(timeouts, "timeouts");
LFWALL_KW(timeout, "timeout");
LFWALL_KW(domain, "domain");

#undef LFWALL_KW

// Mots réservés : jamais identifiants (3.2). Les noms de protocoles et
// d'états ne sont pas réservés : ils sont contextuels.
struct reserved
    : sor<kw_version, kw_include, kw_set, kw_macro, kw_chain, kw_ruleset, kw_routeset, kw_route,
          kw_unroute, kw_rule, kw_unrule, kw_extends, kw_on, kw_via, kw_gateway, kw_policy,
          kw_allow, kw_drop, kw_inspect, kw_with, kw_log, kw_counter, kw_ttl, kw_limit, kw_and,
          kw_or, kw_not, kw_from, kw_to, kw_dport, kw_sport, kw_port, kw_state, kw_conns, kw_len,
          kw_ingress, kw_egress, kw_dynamic, kw_any, kw_proto, kw_default, kw_flags, kw_fragment,
          kw_type, kw_code, kw_comment, kw_rate, kw_vlan, kw_cvlan, kw_none, kw_reject, kw_tcp_reset,
          kw_icmp_unreachable, kw_icmp_admin_prohibited, kw_masquerade, kw_snat> {};

// --- Lexèmes (feuilles de l'arbre) ---------------------------------------------

struct ident : seq<not_at<reserved>, p::identifier> {};
struct number : seq<plus<digit>, not_at<identifier_other>> {};
struct range_lit : seq<plus<digit>, p::string<'.', '.'>, plus<digit>, not_at<identifier_other>> {};

// Nombres à suffixe multiplicateur `k`/`m` (contextuels : taux et `len`).
struct scaled_raw : seq<plus<digit>, opt<one<'k', 'm'>>> {};
struct scaled_num : seq<scaled_raw, not_at<identifier_other>, not_at<p::string<'.', '.'>>> {};
struct len_range : seq<scaled_raw, p::string<'.', '.'>, scaled_raw, not_at<identifier_other>> {};

struct str_char : sor<seq<one<'\\'>, one<'"', '\\'>>, not_one<'"', '\\', '\n'>> {};
struct str_body : until<one<'"'>, str_char> {};
struct string_lit : if_must<one<'"'>, str_body> {};

struct ipv4_text : seq<plus<digit>, one<'.'>, plus<digit>, one<'.'>, plus<digit>, one<'.'>, plus<digit>> {};
struct ipv6_text : seq<star<xdigit>, one<':'>, plus<sor<xdigit, one<':', '.'>>>> {};
struct ip_text : sor<ipv6_text, ipv4_text> {};
struct cidr_lit : seq<ip_text, one<'/'>, plus<digit>, not_at<identifier_other>> {};
struct ip_lit : seq<ip_text, not_at<sor<identifier_other, one<'/'>>>> {};

struct time_unit : seq<one<'s', 'm', 'h'>, not_at<identifier_other>> {};
struct duration_lit : seq<plus<digit>, time_unit> {};
struct rate_lit : seq<scaled_raw, one<'/'>, star<digit>, time_unit> {};

// --- Ponctuation -----------------------------------------------------------------

struct semi : tok<one<';'>> {};
struct route_semi : semi {};
struct comma : tok<one<','>> {};
struct lbrace : tok<one<'{'>> {};
struct rbrace : tok<one<'}'>> {};
struct lparen : tok<one<'('>> {};
struct rparen : tok<one<')'>> {};
struct equals : tok<one<'='>> {};
struct pipe : tok<one<'|'>> {};

// Cibles de `must` : un type par message d'erreur (cf. control.hpp).
struct reserved_as_ident_tag : p::failure {};
struct ident_tok : sor<tok<ident>, seq<at<reserved>, p::raise<reserved_as_ident_tag>>> {};
struct string_tok : tok<string_lit> {};
struct number_tok : tok<number> {};
struct ip_tok : tok<ip_lit> {};
struct duration_tok : tok<duration_lit> {};
struct rate_tok : tok<rate_lit> {};

// --- Expressions de match (3.5) ------------------------------------------------

struct addr_any : tok<kw_any> {};
struct domain_lit : if_must<tok<kw_domain>, string_tok> {};
struct addr_spec : sor<domain_lit, tok<cidr_lit>, tok<ip_lit>, addr_any, tok<ident>> {};

struct port_list : if_must<lbrace, number_tok, star<if_must<comma, number_tok>>, rbrace> {};
struct port_spec : sor<port_list, tok<range_lit>, tok<number>, tok<ident>> {};

struct state_list : seq<ident_tok, star<if_must<pipe, ident_tok>>> {};
struct len_spec : sor<tok<len_range>, tok<scaled_num>> {};

struct m_from : if_must<tok<kw_from>, addr_spec> {};
struct m_to : if_must<tok<kw_to>, addr_spec> {};
struct m_proto_num : if_must<tok<kw_proto>, number_tok> {};
struct m_dport : if_must<tok<kw_dport>, port_spec> {};
struct m_sport : if_must<tok<kw_sport>, port_spec> {};
struct m_port : if_must<tok<kw_port>, port_spec> {};
// `vlan 10` / `vlan 10-20` / `vlan @vids` / `vlan {10,20}` / `vlan none`
// (none = id 0, et 0 n'est pas un VID valide : non taggé). Idem cvlan (C-tag).
struct vlan_spec : sor<tok<kw_none>, port_spec> {};
struct m_vlan : if_must<tok<kw_vlan>, vlan_spec> {};
struct m_cvlan : if_must<tok<kw_cvlan>, vlan_spec> {};
struct m_state : if_must<tok<kw_state>, state_list> {};
struct m_conns : if_must<tok<kw_conns>, rate_tok> {};
struct m_len : if_must<tok<kw_len>, len_spec> {};
struct m_proto_name : tok<ident> {};

// `tcp flags fin|syn|…` (masque : tous les flags listés doivent être posés).
struct flag_list : seq<ident_tok, star<if_must<one<'|'>, ident_tok>>> {};
struct m_flags : if_must<tok<kw_flags>, flag_list> {};
// `icmp type <N|nom> [code N]` — exige icmp/icmpv6 dans la même conjonction.
struct name_tok : tok<seq<p::alpha, star<sor<p::alnum, one<'_'>, one<'-'>>>>> {};
struct icmp_type_val : sor<number_tok, name_tok> {};
struct m_icmp : if_must<tok<kw_type>, icmp_type_val, opt<if_must<tok<kw_code>, number_tok>>> {};
// `fragment` / `not fragment` : fragment non initial (IPv4/IPv6).
struct m_frag : tok<kw_fragment> {};

// Liste des mots-clés de matchers, pour les suggestions « vouliez-vous … ? ».
inline constexpr std::array matcher_keywords{"from",  "to",     "proto", "dport", "sport", "port",
                                              "state", "conns",  "len",   "flags", "icmp",  "fragment",
                                              "vlan",  "cvlan",  "tls",   "http"};

// Dernier recours du sor `matcher` : un identifiant qui n'est aucun matcher
// connu déclenche une erreur dédiée (avec suggestion), pas un E001 générique.
struct matcher_unknown_tag : p::failure {};
struct matcher_unknown : seq<at<ident>, p::raise<matcher_unknown_tag>> {};

struct matcher
    : sor<m_from, m_to, m_proto_num, m_dport, m_sport, m_port, m_state, m_conns, m_len, m_flags,
          m_icmp, m_frag, m_proto_name, m_vlan, m_cvlan, matcher_unknown> {};

// `not (…)` et les parenthèses en général sont refusées en v1 (3.5.3).
struct paren_tag : p::failure {};
struct paren_error : seq<at<one<'('>>, p::raise<paren_tag>> {};
struct not_target : sor<paren_error, matcher> {};
struct m_not : if_must<tok<kw_not>, not_target> {};

struct term : sor<m_not, paren_error, matcher> {};
struct term_after_and : term {};
struct and_term : sor<if_must<tok<kw_and>, term_after_and>, term> {};
struct conj : seq<term, star<and_term>> {};
struct conj_after_or : conj {};
struct expr : seq<conj, star<if_must<tok<kw_or>, conj_after_or>>> {};

// --- Verdicts et modificateurs (3.6) -------------------------------------------

struct v_allow : tok<kw_allow> {};
struct v_drop : tok<kw_drop> {};
struct v_inspect : tok<kw_inspect> {};
struct v_reject : tok<kw_reject> {};
struct verdict : sor<v_allow, v_drop, v_inspect, v_reject> {};

// `reject with tcp-reset | icmp-unreachable | icmp-admin-prohibited` (10.1)
struct mod_reject_kind
    : sor<tok<kw_tcp_reset>, tok<kw_icmp_unreachable>, tok<kw_icmp_admin_prohibited>> {};

struct mod_log : tok<kw_log> {};
// `log rate N/s` — GCRA sur les événements de log (implique `log`) ; avant
// mod_log dans le sor (sinon « log » matche et laisse « rate … » en reste).
struct mod_log_rate : if_must<seq<tok<kw_log>, tok<kw_rate>>, rate_tok> {};
struct mod_counter : tok<kw_counter> {};
struct mod_ttl : if_must<tok<kw_ttl>, duration_tok> {};
struct mod_timeout : if_must<tok<kw_timeout>, duration_tok> {};
struct mod_on_miss : if_must<tok<kw_on_miss>, verdict> {};
struct mod_limit : if_must<tok<kw_limit>, rate_tok> {};
struct comment_clause : if_must<tok<kw_comment>, string_lit> {};
struct modifier
    : sor<mod_log_rate, mod_log, mod_counter, mod_timeout, mod_ttl, mod_on_miss, mod_limit, mod_reject_kind,
          comment_clause> {};
struct modifiers : seq<modifier, star<if_must<comma, modifier>>> {};
struct with_clause : if_must<tok<kw_with>, modifiers> {};

// --- Instructions ----------------------------------------------------------------

struct stmt;
struct stmt_r;

struct block : if_must<lbrace, star<stmt_r>, rbrace> {};

struct arg : sor<tok<cidr_lit>, tok<ip_lit>, tok<range_lit>, tok<number>, string_tok, tok<ident>> {};
struct args : seq<arg, star<if_must<comma, arg>>> {};
struct macro_use : if_must<seq<tok<ident>, lparen>, opt<args>, rparen, semi> {};

struct rule_stmt : if_must<tok<kw_rule>, opt<string_tok>, verdict, opt<expr>, opt<with_clause>, semi> {};
struct policy_stmt : if_must<tok<kw_policy>, verdict, opt<with_clause>, semi> {};
struct unrule_stmt : if_must<tok<kw_unrule>, string_tok, semi> {};

// NAT IPv4 (10.2) : `masquerade;` ou `snat to <IPv4>;` — clauses de chaîne
// egress, mutuellement exclusives (le semi tranche, pas la grammaire).
struct masquerade_stmt : if_must<tok<kw_masquerade>, semi> {};
struct snat_stmt : if_must<tok<kw_snat>, tok<kw_to>, ip_tok, semi> {};

struct set_elem : sor<domain_lit, tok<cidr_lit>, tok<ip_lit>, tok<range_lit>, tok<number>> {};
struct set_elems : seq<set_elem, star<if_must<comma, set_elem>>> {};
struct set_dynamic : tok<kw_dynamic> {};
struct set_body : if_must<equals, lbrace, opt<set_elems>, rbrace, opt<set_dynamic>> {};
struct set_decl : if_must<tok<kw_set>, ident_tok, sor<set_body, set_dynamic>, semi> {};

struct macro_params : seq<ident_tok, star<if_must<comma, ident_tok>>> {};
struct macro_decl : if_must<tok<kw_macro>, ident_tok, lparen, opt<macro_params>, rparen, block> {};

struct on_clause : if_must<tok<kw_on>, string_tok, star<if_must<comma, string_tok>>> {};
struct h_ingress : tok<kw_ingress> {};
struct h_egress : tok<kw_egress> {};
struct hook_kw : sor<h_ingress, h_egress> {};
struct anon_chain : seq<hook_kw, p::must<opt<on_clause>, block>> {};
struct chain_def : if_must<tok<kw_chain>, ident_tok, hook_kw, opt<on_clause>, block> {};

struct via_clause : if_must<tok<kw_via>, string_tok> {};
struct gateway_clause : if_must<tok<kw_gateway>, ip_tok> {};
struct route_with_tag : p::failure {};
struct route_with_error : seq<at<kw_with>, p::raise<route_with_tag>> {};
struct route_stmt
    : if_must<tok<kw_route>, opt<string_tok>, opt<expr>, opt<gateway_clause>, opt<via_clause>,
              opt<route_with_error>, route_semi> {};
struct unroute_stmt : if_must<tok<kw_unroute>, string_tok, semi> {};

struct extends_clause : if_must<tok<kw_extends>, ident_tok, star<if_must<comma, ident_tok>>> {};
struct ruleset_decl : if_must<tok<kw_ruleset>, ident_tok, opt<extends_clause>, block> {};
struct routeset_decl
    : if_must<tok<kw_routeset>, ident_tok, opt<on_clause>, opt<via_clause>, opt<extends_clause>, block> {};

struct include_decl : if_must<tok<kw_include>, string_tok, semi> {};
struct version_decl : if_must<tok<kw_version>, number_tok, semi> {};
// `default drop|allow ;` — verdict des (ifindex, hook) sans chaîne (M3).
struct default_decl : if_must<tok<kw_default>, verdict, semi> {};
// `ct timeouts { default 120s; tcp new 30s; tcp established 300s; tcp closing 60s; udp 60s; icmp 30s; }` (10.4)
struct ct_to_key : sor<kw_default, ident> {};
struct ct_to_item : seq<tok<ct_to_key>, opt<tok<ident>>, duration_tok, semi> {};
struct ct_timeouts_decl : if_must<seq<tok<kw_ct>, tok<kw_timeouts>>, lbrace, star<ct_to_item>, rbrace> {};

struct stmt
    : sor<version_decl, include_decl, set_decl, macro_decl, chain_def, anon_chain, ruleset_decl,
          routeset_decl, route_stmt, unroute_stmt, policy_stmt, masquerade_stmt, snat_stmt, default_decl,
          ct_timeouts_decl, rule_stmt, unrule_stmt, macro_use> {};

// --- Récupération -------------------------------------------------------------------
// Saute une instruction invalide : jusqu'au `;` ou jusqu'à la fin d'un bloc
// équilibré, sans jamais consommer le `}` du bloc englobant.

// Variantes qui ne lèvent jamais : la récupération ne doit pas échouer.
struct skip_string : seq<one<'"'>, star<sor<seq<one<'\\'>, p::any>, not_one<'"', '\n'>>>, opt<one<'"'>>> {};
struct skip_comment : seq<p::string<'/', '*'>, until<p::string<'*', '/'>>> {};
struct skip_block;
struct skip_char : sor<skip_string, line_comment, skip_comment, not_one<';', '{', '}'>> {};
struct skip_block : seq<one<'{'>, star<sor<skip_char, one<';'>, skip_block>>, opt<one<'}'>>> {};
struct skip_ws : star<sor<p::space, line_comment, skip_comment>> {};
struct recover : seq<not_at<sor<one<'}'>, eof>>, star<skip_char>, opt<sor<one<';'>, skip_block>>, skip_ws> {};

struct stmt_r : sor<try_catch_return_false<stmt>, recover> {};

// `}` orphelin au niveau fichier.
struct stray_rbrace : rbrace {};
struct end_of_file : eof {};

struct file : seq<ws, star<sor<stmt_r, stray_rbrace>>, p::must<end_of_file>> {};

} // namespace fw::parser::grammar
