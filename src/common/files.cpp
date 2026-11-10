#include "common/files.hpp"

#include <sys/stat.h>

#include <format>
#include <fstream>
#include <sstream>

namespace fw {

namespace fs = std::filesystem;

std::expected<std::string, std::string> read_file(const fs::path& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f)
        return std::unexpected(std::format("fichier illisible : '{}'", path.string()));
    std::ostringstream ss;
    ss << f.rdbuf();
    return std::move(ss).str();
}

std::optional<std::string> untrusted_reason(const fs::path& path) {
    const auto check_file = [](const fs::path& p) -> std::optional<std::string> {
        struct stat st{};
        // stat (pas lstat) : c'est la cible effectivement lue qui compte.
        if (::stat(p.c_str(), &st) != 0)
            return std::format("fichier '{}' inaccessible", p.string());
        if (st.st_uid != 0)
            return std::format("fichier '{}' n'appartient pas à root (uid {})", p.string(), st.st_uid);
        if (st.st_mode & (S_IWGRP | S_IWOTH))
            return std::format("fichier '{}' modifiable par le groupe ou les autres (mode {:o})", p.string(),
                               st.st_mode & 07777);
        return std::nullopt;
    };
    const auto check_dir = [](const fs::path& p) -> std::optional<std::string> {
        struct stat st{};
        if (::stat(p.c_str(), &st) != 0)
            return std::format("répertoire '{}' inaccessible", p.string());
        if (st.st_uid != 0)
            return std::format("répertoire '{}' n'appartient pas à root (uid {})", p.string(), st.st_uid);
        // Un répertoire inscriptible par le groupe/les autres permet de
        // RENOMMER ce qu'il contient — donc de substituer le fichier. Le bit
        // sticky (1777, ex. /tmp) neutralise ça : on ne peut renommer que ses
        // propres entrées.
        if ((st.st_mode & (S_IWGRP | S_IWOTH)) && !(st.st_mode & S_ISVTX))
            return std::format("répertoire '{}' inscriptible par le groupe ou les autres (mode {:o})", p.string(),
                               st.st_mode & 07777);
        return std::nullopt;
    };
    std::error_code ec;
    const auto real = fs::weakly_canonical(path, ec);
    const auto& target = ec ? path : real;
    if (auto r = check_file(target))
        return r;
    // TOUS les ancêtres (8.2) : un grand-parent inscriptible permettrait de
    // remplacer le parent par renommage et donc de substituer le fichier.
    // Note TOCTOU : stat puis lecture ne sont pas atomiques ; seul root peut
    // exploiter la fenêtre une fois les contrôles passés (fichiers root 0755).
    for (auto dir = target.parent_path().empty() ? fs::path(".") : target.parent_path();
         !dir.empty() && dir != dir.parent_path(); dir = dir.parent_path())
        if (auto r = check_dir(dir))
            return r;
    return std::nullopt;
}

} // namespace fw
