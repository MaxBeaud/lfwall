// S5 (CWE-494) — vérification d'intégrité de l'objet BPF (code noyau chargé
// avec CAP_BPF). Voir bpf_verify.hpp pour le contrat et la priorité des
// empreintes attendues.

#include "daemon/bpf_verify.hpp"

#include "common/sha256.hpp"

#include <fstream>
#include <sstream>

namespace fw::daemon {

namespace fs = std::filesystem;

// Parseur SHASUMS256.txt : format « <empreinte> [ *]<chemin> » (sortie de
// sha256sum). Lignes vides et commentaires (« # ») ignorées ; toute autre
// ligne mal formée est une erreur nommée (le fichier est la référence de
// sécurité : on ne saute pas silencieusement une ligne douteuse).
std::expected<std::vector<ShasumEntry>, std::string> parse_shasums256(std::string_view content) {
    std::vector<ShasumEntry> out;
    std::size_t line_no = 0;
    for (std::size_t pos = 0; pos < content.size();) {
        const auto nl = content.find('\n', pos);
        const auto line = content.substr(pos, nl == std::string_view::npos ? content.size() - pos : nl - pos);
        pos = nl == std::string_view::npos ? content.size() + 1 : nl + 1;
        ++line_no;
        auto l = line;
        if (!l.empty() && l.back() == '\r')
            l.remove_suffix(1);
        if (l.empty() || l.front() == '#')
            continue;
        // <64 hex> puis un espace, puis un « * » optionnel (mode binaire),
        // puis le chemin. Tolérant aux espaces superflus en tête de chemin.
        const auto digest = normalize_sha256(l.substr(0, 64));
        if (!digest || l.size() < 66 || l[64] != ' ')
            return std::unexpected(std::format("ligne {} : format attendu « <empreinte> [ *]<fichier> »", line_no));
        auto path = l.substr(65);
        if (path.empty())
            return std::unexpected(std::format("ligne {} : nom de fichier manquant", line_no));
        if (path.front() == '*' || path.front() == ' ')
            path.remove_prefix(1);
        if (path.empty())
            return std::unexpected(std::format("ligne {} : nom de fichier manquant", line_no));
        out.push_back({*digest, std::string(path)});
    }
    return out;
}

BpfIntegrity verify_bpf_object(std::span<const std::uint8_t> object,
                               const fs::path& path, std::string_view flag, std::string_view env) {
    BpfIntegrity out;
    // L'empreinte des octets lus pré-drop ; la lecture du disque a déjà eu
    // lieu, elle n'est refaite jamais ici (pas de course avec le fichier).
    out.computed = sha256_hex(object);

    // 1. Drapeau (prioritaire). Une empreinte mal formée = erreur bloquante :
    //    l'opérateur a DEMANDÉ une vérification, on ne la dégrade pas.
    if (!flag.empty()) {
        if (auto n = normalize_sha256(flag)) {
            out.expected = *n;
            out.source = "--bpf-sha256";
        } else {
            out.error = std::format("--bpf-sha256 : empreinte mal formée « {} » (64 chiffres hexadécimaux attendus)", flag);
            return out;
        }
    }
    // 2. Variable d'environnement.
    if (!out.expected && !out.error) {
        if (!env.empty()) {
            if (auto n = normalize_sha256(env)) {
                out.expected = *n;
                out.source = "LFWALL_BPF_SHA256";
            } else {
                out.error = std::format("LFWALL_BPF_SHA256 : empreinte mal formée « {} » (64 chiffres hexadécimaux attendus)", env);
                return out;
            }
        }
    }
    // 3. SHASUMS256.txt à côté de l'objet : absent du répertoire = simple
    //    avertissement ; présent mais inexploitable = avertissement (l'objet
    //    reste chargeable, S5 précise « continue »).
    if (!out.expected && !out.error) {
        std::error_code ec;
        const auto sums = fs::weakly_canonical(path, ec).parent_path() / "SHASUMS256.txt";
        std::ifstream in(sums);
        if (in) {
            std::ostringstream ss;
            ss << in.rdbuf();
            const auto entries = parse_shasums256(ss.str());
            if (!entries) {
                out.warnings.push_back(sums.string() + " : " + entries.error());
            } else {
                const auto base = path.filename().string();
                for (const auto& e : *entries)
                    if (e.path == base || fs::path(e.path).filename() == base) {
                        out.expected = e.digest;
                        out.source = "SHASUMS256.txt";
                        break;
                    }
                if (!out.expected)
                    out.warnings.push_back(std::format(
                        "{} : aucune entrée pour « {} » — vérification d'intégrité inactive",
                        sums.string(), base));
            }
        }
    }

    // Divergence = refus fermé (fail-closed). Absence d'attendu = avertissement
    // visible (workflows de dev), mais l'empreinte calculée est TOUJOURS
    // journalisée côté démon pour auditabilité.
    if (out.expected && *out.expected != out.computed)
        out.error = std::format(
            "objet BPF « {} » : empreinte SHA-256 inattendue (attendu {} d'après {}, obtenu {}) — "
            "fichier modifié ou substitué : refus de charger (CWE-494)",
            path.string(), *out.expected, out.source, out.computed);

    if (!out.expected && !out.error)
        out.warnings.push_back(std::format(
            "objet BPF « {} » chargé SANS vérification d'intégrité : aucune empreinte attendue "
            "(--bpf-sha256, LFWALL_BPF_SHA256 ou SHASUMS256.txt à côté de l'objet) — SHA-256 calculé : {}",
            path.string(), out.computed));

    return out;
}

} // namespace fw::daemon
