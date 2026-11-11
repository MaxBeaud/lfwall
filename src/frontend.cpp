#include "frontend.hpp"

#include "common/files.hpp"
#include "parser/parser.hpp"

#include <format>

namespace fw {

FrontendResult run_frontend(const FrontendRequest& req) {
    FrontendResult out;
    auto parsed = parser::parse_file(req.file, {.trusted_files_only = req.trusted_files_only});
    out.diags.append(parsed.diags);
    // Erreurs de syntaxe : on résout quand même pour remonter les erreurs
    // sémantiques des parties valides (3.8 : jusqu'à 20 diagnostics).
    auto resolved = sema::resolve(parsed.file, req.options);
    out.diags.append(resolved.diags);
    out.config = std::move(resolved.config);
    if (!req.bind_luau)
        return out;

    out.script_path = req.script;
    if (out.script_path.empty()) {
        auto candidate = req.file;
        candidate.replace_extension(".luau");
        if (std::filesystem::exists(candidate))
            out.script_path = candidate;
    }
    if (!out.script_path.empty()) {
        if (const auto why = req.trusted_files_only ? untrusted_reason(out.script_path) : std::nullopt) {
            out.diags.error({out.script_path.string(), 0, 0}, Code::UntrustedFile,
                            std::format("{} : refusé pour un déploiement root (8.2)", *why), "chown root et chmod go-w");
            return out;
        }
        out.script = luau::load_script(out.script_path, out.diags, req.trusted_files_only);
    }
    // Script invalide : ne pas cumuler « fonction absente » sur chaque règle.
    if (out.script_path.empty() || out.script)
        luau::bind(out.config, out.script ? &*out.script : nullptr, out.diags);
    return out;
}

} // namespace fw
