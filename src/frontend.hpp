#pragma once

// Chaîne de compilation complète d'une configuration :
// parse (+ include) → résolution → liaison Luau. Ne déploie rien.

#include "common/diagnostic.hpp"
#include "ir/ir.hpp"
#include "luau/inspect.hpp"
#include "sema/resolver.hpp"

#include <filesystem>
#include <optional>

namespace fw {

struct FrontendRequest {
    std::filesystem::path file;
    sema::Options options;
    // Script Luau ; vide = `<fichier>.luau` à côté du fichier s'il existe.
    std::filesystem::path script;
    bool bind_luau = true;
    // Déploiement root (8.2) : règles, includes et script doivent appartenir
    // à root et n'être modifiables ni par le groupe ni par les autres.
    bool trusted_files_only = false;
};

struct FrontendResult {
    ir::Config config;
    std::optional<luau::Script> script;
    std::filesystem::path script_path; // vide si aucun
    Diagnostics diags;

    [[nodiscard]] bool ok() const noexcept { return !diags.has_errors(); }
};

[[nodiscard]] FrontendResult run_frontend(const FrontendRequest& req);

} // namespace fw
