#pragma once

// Lecture de fichiers et politique de confiance (8.2, S6 anti-TOCTOU CWE-367).

#include <expected>
#include <filesystem>
#include <optional>
#include <string>

#include "common/fd.hpp"

#include <sys/stat.h>

namespace fw {

// Lecture « ordinaire » (hors politique de confiance : `check` non root, état).
[[nodiscard]] std::expected<std::string, std::string> read_file(const std::filesystem::path& path);

// Lecture complète depuis un descripteur déjà ouvert (compagnon de open_trusted).
[[nodiscard]] std::expected<std::string, std::string> read_from_fd(int fd);

// Fichier digne de confiance pour un déploiement root (8.2) : le fichier et
// son répertoire parent appartiennent à root et ne sont modifiables ni par le
// groupe ni par les autres. nullopt si conforme, sinon la raison du refus.
// Pré-contrôle par chemins (stat) : reste utile pour les diagnostics, mais la
// garantie anti-TOCTOU est portée par open_trusted (ci-dessous).
[[nodiscard]] std::optional<std::string> untrusted_reason(const std::filesystem::path& path);

// Fichier ouvert en confiance (S6, CWE-367) : le contrôle (fstat sur le descripteur
// réellement obtenu) et l'ouverture forment UNE seule opération — il n'existe
// plus de fenêtre « stat puis relecture » pendant laquelle l'attaquant peut
// substituer le fichier. La lecture se fait ensuite depuis ce même descripteur
// (read_from_fd), pas en ré-ouvrant le chemin.
//
// Méthode : openat2(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS) relatif au
// répertoire résolu du fichier, puis fstat sur le descripteur (fichier
// régulier, root, non inscriptible groupe/autres) — les mêmes attentes que
// untrusted_reason (8.2), plus les ancêtres (pré-contrôle par chemins).
// openat2 absent du noyau (ENOSYS) : repli open(O_NOFOLLOW) + fstat +
// vérification realpath du descripteur, clairement journalisé (moins strict).
// `confiance` = false : ouverture ordinaire sans contrôle (mode `check`).
struct TrustedOpen {
    Fd fd;
    struct ::stat st {};
};

[[nodiscard]] std::expected<TrustedOpen, std::string>
open_trusted(const std::filesystem::path& path, bool confiance);

} // namespace fw
