#pragma once

// S5 (CWE-494) — intégrité de l'objet BPF chargé par le démon.
//
// L'objet BPF (.bpf.o) contient le code noyau exécuté avec CAP_BPF : avant ce
// correctif, c'était le SEUL intrant du démon sans contrôle de confiance
// (tout le reste passe par untrusted_reason(), 8.2). La vérification suit une
// précision exacte : calcul de l'empreinte SHA-256 des octets LUS (avant
// changement de root / drop des capacités — pas de race avec le disque après
// la lecture), comparaison à l'empreinte attendue, par ordre de priorité :
//   1. le drapeau `--bpf-sha256` de lfwalld ;
//   2. la variable d'environnement LFWALL_BPF_SHA256 ;
//   3. une entrée du fichier SHASUMS256.txt à côté de l'objet (format
//      standard sha256sum « <empreinte>  *<nom de fichier> », correspondance
//      par nom de base).
//
// Conséquence fail-open vs fail-closed (mandat S5) :
//   - AUCUNE empreinte attendue trouvée → avertissement visible en français
//     et poursuite (les workflows de développement sans SHASUMS continuent) ;
//   - empreinte attendue ET divergence → REFUS FERMÉ : erreur précise en
//     français, lfwalld refuse de charger.
//
// Hors périmètre (documenté pour l'orchestrateur) : la structure ELF
// (sections, relocations) est validée par libbpf au bpf_object__open_mem ;
// une validation plus fine du nombre de sections/relocations (classe
// CVE-2025-29481) relèverait d'un travail d'outillage de release (vérification
// reproductible, signature détachée), pas du démon.

#include <cstdint>
#include <expected>
#include <filesystem>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace fw::daemon {

// Rapport de vérification (S5) : empreinte calculée, attendu résolu (s'il
// existe) et sa source, avertissements non bloquants, erreur bloquante.
struct BpfIntegrity {
    std::string computed;                // empreinte des octets lus (hex minuscules, 64 caractères)
    std::optional<std::string> expected; // empreinte attendue, si déclarée quelque part
    std::string source;                  // d'où vient l'attendu : "--bpf-sha256", "LFWALL_BPF_SHA256", "SHASUMS256.txt"
    std::vector<std::string> warnings;   // diagnostics non bloquants (français)
    std::optional<std::string> error;    // présent = refus de charger (fail-closed)
};

// Vérifie l'objet BPF AVANT chargement (pré-drop). `flag` = valeur de
// `--bpf-sha256` (vide = non déclarée), `env` = LFWALL_BPF_SHA256
// (vide : non déclarée). Les avertissements (dont l'absence d'attendu) sont
// destinés au log de démarrage.
[[nodiscard]] BpfIntegrity verify_bpf_object(std::span<const std::uint8_t> object,
                                             const std::filesystem::path& path,
                                             std::string_view flag, std::string_view env);

// Entrées optionnelles de SHASUMS256.txt (format sha256sum) : empreinte
// minuscule + chemin. Exposé pour les tests du parseur.
struct ShasumEntry {
    std::string digest; // hexadécimal minuscule (64 caractères)
    std::string path;
};

[[nodiscard]] std::expected<std::vector<ShasumEntry>, std::string>
parse_shasums256(std::string_view content);

} // namespace fw::daemon
