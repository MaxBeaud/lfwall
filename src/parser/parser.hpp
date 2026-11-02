#pragma once

#include "common/diagnostic.hpp"
#include "parser/ast.hpp"

#include <filesystem>
#include <string>
#include <string_view>

namespace fw::parser {

// Versions du langage acceptées (3.4 `version` : contrat strict).
inline constexpr int min_dsl_version = 1;
inline constexpr int max_dsl_version = 1;

inline constexpr std::size_t max_include_depth = 16;

struct ParseResult {
    ast::File file;
    Diagnostics diags;
};

// Parse un fichier `.fw` et résout ses `include` (chemins relatifs au fichier
// incluant). Ne lève pas : toute erreur est un diagnostic.
[[nodiscard]] ParseResult parse_file(const std::filesystem::path& path);

// Parse un texte en mémoire ; `name` sert aux diagnostics et à la résolution
// des `include` relatifs.
[[nodiscard]] ParseResult parse_string(std::string_view source, const std::string& name = "<string>");

} // namespace fw::parser
