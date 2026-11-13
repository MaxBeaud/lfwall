#pragma once

// Contrôle PEGTL : chaque `raise()` (échec d'un `must`) est enregistré dans
// le `SyntaxSink` avec un message en français, puis l'exception remonte
// jusqu'au `try_catch_return_false` de l'instruction, qui déclenche la
// récupération (grammar.hpp).

#include "common/diagnostic.hpp"
#include "parser/grammar.hpp"

#include <format>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace fw::parser {

struct SyntaxError {
    std::size_t line = 0;
    std::size_t column = 0;
    std::size_t offset = 0; // octet dans le fichier
    Code code = Code::Syntax;
    std::string message;
};

// État utilisateur transmis au parse : erreurs de syntaxe enregistrées.
struct SyntaxSink {
    std::vector<SyntaxError> errors;
};

struct ErrorInfo {
    Code code = Code::Syntax;
    std::string_view message;
};

template <typename Rule>
inline constexpr ErrorInfo error_info{};

#define LFWALL_ERR(rule, code, msg) \
    template <>                     \
    inline constexpr ErrorInfo error_info<grammar::rule>{Code::code, msg}

LFWALL_ERR(block_comment_body, Syntax, "commentaire /* non terminé");
LFWALL_ERR(str_body, InvalidString, "chaîne non terminée ou échappement invalide (seuls \\\" et \\\\ sont admis)");
LFWALL_ERR(reserved_as_ident_tag, Syntax, "mot-clé réservé utilisé comme identifiant");
LFWALL_ERR(ident_tok, Syntax, "identifiant attendu");
LFWALL_ERR(string_tok, Syntax, "chaîne \"…\" attendue");
LFWALL_ERR(number_tok, InvalidNumber, "nombre attendu");
LFWALL_ERR(ip_tok, InvalidCidr, "adresse IP attendue (sans préfixe)");
LFWALL_ERR(duration_tok, InvalidDuration, "durée attendue (ex. 30s, 5m, 1h)");
LFWALL_ERR(rate_tok, InvalidRate, "taux attendu (ex. 10/s, 1k/m, 10/1m)");
LFWALL_ERR(semi, Syntax, "';' attendu");
LFWALL_ERR(route_semi, Syntax, "';' attendu — dans une route, 'gateway' puis 'via' terminent la déclaration");
LFWALL_ERR(rbrace, Syntax, "'}' attendu");
LFWALL_ERR(rparen, Syntax, "')' attendu");
LFWALL_ERR(equals, Syntax, "'=' attendu");
LFWALL_ERR(lbrace, Syntax, "'{' attendu");
LFWALL_ERR(block, Syntax, "bloc '{ … }' attendu");
LFWALL_ERR(addr_spec, InvalidCidr, "adresse attendue (CIDR, nom de set ou 'any')");
LFWALL_ERR(port_spec, InvalidPort, "port attendu (nombre, plage N..M, set ou liste {…})");
LFWALL_ERR(state_list, InvalidState, "état attendu (new, established, related, invalid)");
LFWALL_ERR(len_spec, InvalidRange, "taille attendue (nombre ou plage N..M)");
LFWALL_ERR(paren_tag, NotOnMatcher, "parenthèses interdites en v1 : 'not' ne s'applique qu'à un matcher simple (3.5.3)");
LFWALL_ERR(matcher_unknown_tag, MatcherUnknown, "matcher inconnu");
LFWALL_ERR(not_target, NotOnMatcher, "'not' doit être suivi d'un matcher simple (3.5.3)");
LFWALL_ERR(term_after_and, Syntax, "matcher attendu après 'and'");
LFWALL_ERR(conj_after_or, Syntax, "matcher attendu après 'or'");
LFWALL_ERR(verdict, Syntax, "verdict attendu (allow, drop ou inspect)");
LFWALL_ERR(modifiers, ModifierInvalid, "modificateur attendu après 'with' (log, log rate, counter, ttl, on-miss, limit, comment)");
LFWALL_ERR(modifier, ModifierInvalid, "modificateur attendu (log, log rate, counter, ttl, on-miss, limit, comment)");
LFWALL_ERR(arg, MacroBadArgument, "argument de macro attendu (nombre, plage, CIDR, chaîne ou identifiant)");
LFWALL_ERR(set_elem, SetIncoherent, "élément de set attendu (CIDR, port ou plage)");
LFWALL_ERR(hook_kw, Syntax, "hook attendu (ingress ou egress)");
LFWALL_ERR(route_with_tag, RouteForbiddenMatcher, "modificateurs 'with' interdits dans une route (3.11)");
LFWALL_ERR(end_of_file, Syntax, "instruction inattendue");

#undef LFWALL_ERR

// Aperçu du texte à la position courante, pour « trouvé « … » ».
template <typename ParseInput>
[[nodiscard]] std::string lookahead(const ParseInput& in) {
    std::string out;
    // Vue bornée sur le reste de l'entrée : pas d'arithmétique de pointeur.
    for (const char c : std::string_view{in.current(), in.end()}) {
        if (c == '\n' || ((c == ' ' || c == '\t') && !out.empty()))
            break;
        if (c != ' ' && c != '\t')
            out += c;
        if (out.size() >= 24)
            break;
    }
    return out;
}

template <typename Rule>
struct control : tao::pegtl::normal<Rule> {
    template <typename ParseInput, typename... States>
    [[noreturn]] static void raise(const ParseInput& in, States&&... st) {
        constexpr ErrorInfo info = error_info<Rule>;
        const auto found = lookahead(in);
        auto message = info.message.empty() ? std::string("syntaxe invalide") : std::string(info.message);
        message += found.empty() ? std::string(", fin de fichier atteinte") : std::format(", trouvé « {} »", found);
        // Suggestion « vouliez-vous … ? » pour un matcher inconnu (style rustc).
        if constexpr (std::is_same_v<Rule, grammar::matcher_unknown_tag>) {
            if (const auto best = closest_match(found, grammar::matcher_keywords); !best.empty())
                message += " — " + did_you_mean(found, best);
        }

        const auto pos = in.current_position();
        (record(st, pos, info.code, message), ...);
        tao::pegtl::normal<Rule>::raise(in, st...);
    }

private:
    template <typename Position>
    static void record(SyntaxSink& sink, const Position& pos, Code code, const std::string& msg) {
        sink.errors.push_back({pos.line, pos.column, pos.count, code, msg});
    }
    template <typename State, typename Position>
    static void record(State&, const Position&, Code, const std::string&) {}
};

} // namespace fw::parser
