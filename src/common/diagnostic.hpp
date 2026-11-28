#pragma once

#include <cstddef>
#include <cstdint>
#include <format>
#include <map>
#include <set>
#include <string>
#include <tuple>
#include <string_view>
#include <vector>

namespace fw {

// Position d'un élément dans un fichier source (1-based ; 0 = inconnu).
struct SourceLoc {
    std::string file;
    std::size_t line = 0;
    std::size_t column = 0;

    [[nodiscard]] std::string to_string() const;
    friend bool operator==(const SourceLoc&, const SourceLoc&) = default;
};

enum class Severity : std::uint8_t { Error, Warning };

// Codes de diagnostic (3.8). Le libellé stable (`E0xx` / `W0xx`) fait partie
// du format machine : ne jamais renuméroter un code existant.
enum class Code : std::uint16_t {
    // --- syntaxe / lexique
    Syntax = 1,
    UnknownKeyword,
    InvalidCidr,
    InvalidPort,
    InvalidRange,
    InvalidRate,
    InvalidDuration,
    InvalidNumber,
    InvalidString,
    InvalidProto,
    InvalidState,
    MatcherUnknown, // identifiant qui n'est aucun matcher connu (avec suggestion)
    NotOnMatcher,
    MisplacedItem,
    VersionNotSupported,
    NestingTooDeep,
    // --- sets
    SetUnknown = 20,
    SetDeclaredAfterUse,
    SetIncoherent,
    SetTooLarge,
    SetKindMismatch,
    // --- macros
    MacroUnknown = 30,
    MacroArity,
    MacroRecursion,
    MacroDepth,
    MacroFreeReference,
    MacroDeclaredAfterUse,
    MacroBadArgument,
    // --- include
    IncludeCycle = 40,
    IncludeDepth,
    IncludeNotFound,
    UntrustedFile,
    // --- chaînes / règles
    ChainNoPolicy = 50,
    ChainDuplicateIface,
    ChainSiblingConflict,
    ChainTooManyRules,
    PolicyDuplicate,
    PolicyInspectNoLimit,
    PortWithoutProto,
    DnfOverflow,
    DuplicateMatcher,
    ConnsUnavailable,
    ModifierInvalid,
    // --- NAT IPv4 (10.2)
    NatNotEgress = 61,      // clause NAT hors d'une chaîne egress
    NatConflict,            // `masquerade` et `snat` dans la même chaîne
    NatInvalidAddress,      // `snat to` non IPv4
    NatNoInterface,         // `masquerade` sans interface de sortie unique
    // --- rulesets / routesets
    RulesetUnknown = 70,
    RulesetCycle,
    RulesetConflict,
    PolicyConflict,
    UnruleNoTarget,
    RootNotFound,
    DuplicateIdentifier,
    ReservedName,
    RouteNoVia,
    RouteForbiddenMatcher,
    UnrouteNoTarget,
    RulesetDependency,
    TypeWithoutIcmp,
    FlagsWithoutTcp,
    // --- Luau
    LuauInvalidName = 90,
    LuauMissingFunction,
    LuauOrphanFunction,
    LuauNotStrict,
    LuauCompile,
    LuauCodegenUnsupported,
    LuauScriptNotFound,

    // --- avertissements
    WarnUnreachable = 200,
    WarnPolicyLogNoLimit,
    WarnDuplicateRuleName,
    WarnLimitOnIngressAllow,
    WarnEmptySet,
    WarnInspectNoLimit,
    WarnOnMissAllow,
    WarnUnreferencedChain,
    WarnCidrHostBits,
};

[[nodiscard]] constexpr bool is_warning(Code c) noexcept {
    return static_cast<std::uint16_t>(c) >= 200;
}

struct Diagnostic {
    SourceLoc loc;
    Code code = Code::Syntax;
    std::string message;
    std::string suggestion; // vide si aucune

    [[nodiscard]] Severity severity() const noexcept {
        return is_warning(code) ? Severity::Warning : Severity::Error;
    }
    // `fichier:ligne:colonne — code — message` (3.8)
    [[nodiscard]] std::string format() const;
};

[[nodiscard]] std::string code_label(Code c);

// Collecteur de diagnostics. Plafonne à `max_per_file` erreurs par fichier
// (3.8 : jusqu'à 20) ; les avertissements ne sont pas plafonnés.
class Diagnostics {
public:
    static constexpr std::size_t max_per_file = 20;

    void error(SourceLoc loc, Code code, std::string message, std::string suggestion = {});
    void warning(SourceLoc loc, Code code, std::string message, std::string suggestion = {});
    void add(Diagnostic d);
    void append(const Diagnostics& other);

    [[nodiscard]] bool has_errors() const noexcept { return error_count_ > 0; }
    [[nodiscard]] std::size_t error_count() const noexcept { return error_count_; }
    [[nodiscard]] const std::vector<Diagnostic>& all() const noexcept { return items_; }
    // Diagnostics triés par (fichier, ligne, colonne) : sortie déterministe.
    [[nodiscard]] std::vector<Diagnostic> sorted() const;

private:
    std::vector<Diagnostic> items_;
    std::size_t error_count_ = 0;
    // Index pour un `add` en O(log n) (plafond par fichier, déduplication).
    std::map<std::string, std::size_t, std::less<>> errors_per_file_;
    std::set<std::tuple<std::string, std::size_t, std::size_t, Code, std::string>> seen_;
};

// Distance d'édition (Levenshtein), pour les suggestions « vouliez-vous ».
[[nodiscard]] std::size_t edit_distance(std::string_view a, std::string_view b);

// Meilleur candidat à distance ≤ 2 ; vide si aucun.
template <typename Range>
[[nodiscard]] std::string closest_match(std::string_view word, const Range& candidates) {
    std::string best;
    std::size_t best_d = 3;
    for (const auto& c : candidates) {
        const auto d = edit_distance(word, c);
        if (d < best_d) {
            best_d = d;
            best = std::string(c);
        }
    }
    return best;
}

[[nodiscard]] inline std::string did_you_mean(std::string_view got, std::string_view want) {
    return std::format("'{}' → vouliez-vous '{}' ?", got, want);
}

} // namespace fw
