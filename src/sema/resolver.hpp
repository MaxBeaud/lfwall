#pragma once

// Résolution sémantique : AST → IR (3.4, 3.5, 3.8, 3.11).
//
// Étapes : collecte des modules (rulesets/routesets), linéarisation de
// l'héritage, table de noms effective (sets/macros, liaison tardive : un
// override enfant s'applique aussi aux règles héritées), expansion des
// macros, fusion des chaînes par (hook, iface), `unrule`/`unroute`, mise en
// DNF et validations. Les avertissements n'empêchent pas le déploiement.

#include "common/diagnostic.hpp"
#include "ir/ir.hpp"
#include "parser/ast.hpp"
#include "xdp/abi.h"

#include <string>
#include <vector>

namespace fw::sema {

// Nom du ruleset/routeset implicite formé par les items du fichier d'entrée.
inline constexpr std::string_view root_name = "root";

inline constexpr std::size_t max_dnf = 64;
// Borne de chaîne post-fusion (SPEC 3.8). Source unique : la constante ABI
// partagée avec le programme XDP — les deux ne peuvent pas diverger.
inline constexpr std::size_t max_rules_per_chain = LFW_MAX_RULES;
static_assert(max_rules_per_chain == 4096, "SPEC 3.8 : borne de chaîne = 4096 règles post-fusion");
inline constexpr std::size_t max_set_size = 65'536;
inline constexpr std::size_t max_macro_depth = 8;

struct Options {
    std::string root_ruleset;              // vide = racine implicite (`--root`)
    std::string root_routeset;             // vide = racine implicite (`--routeset`)
    // Racines additionnelles (D18), dans l'ordre d'activation : fusionnées
    // comme si elles étaient ajoutées à la fin de la liste `extends` de la
    // racine principale. Une racine déjà atteinte par héritage est sans effet.
    std::vector<std::string> extra_rulesets;
    std::vector<std::string> extra_routesets;
    // Tables de flows disponibles (D1 option a) : sinon `conns` est refusé.
    bool flows_available = true;
};

struct Result {
    ir::Config config;
    Diagnostics diags;
};

[[nodiscard]] Result resolve(const ast::File& file, const Options& opts = {});

} // namespace fw::sema
