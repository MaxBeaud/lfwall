#pragma once

// Lecture de fichiers et politique de confiance (8.2).

#include <expected>
#include <filesystem>
#include <optional>
#include <string>

namespace fw {

[[nodiscard]] std::expected<std::string, std::string> read_file(const std::filesystem::path& path);

// Fichier digne de confiance pour un déploiement root (8.2) : le fichier et
// son répertoire parent appartiennent à root et ne sont modifiables ni par le
// groupe ni par les autres. nullopt si conforme, sinon la raison du refus.
[[nodiscard]] std::optional<std::string> untrusted_reason(const std::filesystem::path& path);

} // namespace fw
