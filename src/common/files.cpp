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
    const auto check = [](const fs::path& p, std::string_view what) -> std::optional<std::string> {
        struct stat st{};
        // stat (pas lstat) : c'est la cible effectivement lue qui compte.
        if (::stat(p.c_str(), &st) != 0)
            return std::format("{} '{}' inaccessible", what, p.string());
        if (st.st_uid != 0)
            return std::format("{} '{}' n'appartient pas à root (uid {})", what, p.string(), st.st_uid);
        if (st.st_mode & (S_IWGRP | S_IWOTH))
            return std::format("{} '{}' modifiable par le groupe ou les autres (mode {:o})", what, p.string(),
                               st.st_mode & 07777);
        return std::nullopt;
    };
    std::error_code ec;
    const auto real = fs::weakly_canonical(path, ec);
    const auto& target = ec ? path : real;
    if (auto r = check(target, "fichier"))
        return r;
    return check(target.parent_path().empty() ? fs::path(".") : target.parent_path(), "répertoire");
}

} // namespace fw
