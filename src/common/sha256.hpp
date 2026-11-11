#pragma once

// SHA-256 (FIPS 180-4) — utilisé pour la vérification d'intégrité de l'objet
// BPF chargé par le démon (constat S5 de l'audit : le seul intrant contenant
// du code noyau ne passait par aucun contrôle).
//
// Implémentation volontairement autonome (aucune dépendance, aucun ifdef) :
// la table K et la compression standard, testées sur les vecteurs NIST dans
// tests/main.cpp.

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace fw {

// Empreinte SHA-256 d'un tampon (une passe, pas de streaming : l'objet BPF
// tient en mémoire).
[[nodiscard]] std::array<std::uint8_t, 32> sha256(std::span<const std::uint8_t> data);

// Empreinte SHA-256 d'une chaîne, en hexadécimal minuscule (64 caractères) —
// format des fichiers SHASUMS256.txt et des logs du démon.
[[nodiscard]] std::string sha256_hex(std::string_view data);

// Empreinte SHA-256 d'un tampon, en hexadécimal minuscule.
[[nodiscard]] std::string sha256_hex(std::span<const std::uint8_t> data);

// Normalise une empreinte attendue : 64 chiffres hexadécimaux (casse
// quelconque), en minuscules ; std::nullopt si mal formée.
[[nodiscard]] std::optional<std::string> normalize_sha256(std::string_view hex);

} // namespace fw
