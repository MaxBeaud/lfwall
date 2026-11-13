#include "common/files.hpp"

#include <fcntl.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstdint>
#include <cstring>
#include <format>
#include <fstream>
#include <optional>
#include <print>
#include <sstream>

#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define LFWALL_HAVE_OPENAT2_H 1
#else
// openat2 absent des en-têtes du système : définitions locales (uapi, man 2 openat2).
struct open_how {
    std::uint64_t flags;
    std::uint64_t mode;
    std::uint64_t resolve;
};
constexpr std::uint64_t RESOLVE_NO_MAGICLINKS = 0x02;
constexpr std::uint64_t RESOLVE_BENEATH = 0x08;
constexpr std::uint64_t RESOLVE_IN_ROOT = 0x10;
#endif

namespace fw {

namespace fs = std::filesystem;

namespace {

// Attentes 8.2 portées par un struct stat (communes à untrusted_reason et à
// open_trusted) : fichier régulier appartenant à root, non inscriptible par
// le groupe ni les autres.
std::optional<std::string> stat_reason_file(const fs::path& p, const struct ::stat st) {
    if (!S_ISREG(st.st_mode))
        return std::format("fichier '{}' n'est pas un fichier régulier (mode {:o})", p.string(), st.st_mode & 07777);
    if (st.st_uid != 0)
        return std::format("fichier '{}' n'appartient pas à root (uid {})", p.string(), st.st_uid);
    if (st.st_mode & (S_IWGRP | S_IWOTH))
        return std::format("fichier '{}' modifiable par le groupe ou les autres (mode {:o})", p.string(),
                           st.st_mode & 07777);
    return std::nullopt;
}

} // namespace

std::expected<std::string, std::string> read_file(const fs::path& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f)
        return std::unexpected(std::format("fichier illisible : '{}'", path.string()));
    std::ostringstream ss;
    ss << f.rdbuf();
    return std::move(ss).str();
}

std::expected<std::string, std::string> read_from_fd(const int fd) {
    std::string out;
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return std::unexpected(std::format("lecture : {}", std::strerror(errno)));
        }
        if (n == 0)
            break;
        out.append(buf, static_cast<std::size_t>(n));
    }
    return out;
}

std::optional<std::string> untrusted_reason(const fs::path& path) {
    const auto check_file = [](const fs::path& p) -> std::optional<std::string> {
        struct stat st{};
        // stat (pas lstat) : c'est la cible effectivement lue qui compte.
        if (::stat(p.c_str(), &st) != 0)
            return std::format("fichier '{}' inaccessible", p.string());
        return stat_reason_file(p, st);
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
    // (S6 : la fenêtre « stat puis relecture » qui subsistait ici est fermée
    // par open_trusted — contrôle refait par fstat sur le descripteur ouvert.)
    for (auto dir = target.parent_path().empty() ? fs::path(".") : target.parent_path();
         !dir.empty() && dir != dir.parent_path(); dir = dir.parent_path())
        if (auto r = check_dir(dir))
            return r;
    return std::nullopt;
}

std::expected<TrustedOpen, std::string> open_trusted(const fs::path& path, const bool confiance) {
    if (!confiance) {
        // Politique relâchée (mode `check` non root) : simple ouverture.
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            return std::unexpected(std::format("fichier '{}' illisible : {}", path.string(), std::strerror(errno)));
        struct ::stat st{};
        if (::fstat(fd, &st) != 0) {
            const int e = errno;
            ::close(fd);
            return std::unexpected(std::format("fstat('{}') : {}", path.string(), std::strerror(e)));
        }
        return TrustedOpen{Fd(fd), st};
    }

    // Pré-contrôle par chemins : mêmes règle et messages qu'avant (8.2, tous
    // les ancêtres — refus si un ancêtre devient inscriptible). L'essentiel,
    // le contrôle du fichier réel, est refait par fstat sur le descripteur
    // ouvert ci-dessous : la lecture ne peut porter que sur ce qui a été
    // contrôlé (S6, CWE-367).
    if (const auto why = untrusted_reason(path))
        return std::unexpected(*why);

    std::error_code ec;
    const auto canon = fs::weakly_canonical(path, ec);
    if (ec)
        return std::unexpected(std::format("résolution de '{}' impossible : {}", path.string(), ec.message()));
    // Le répertoire de base est canonique, mais le composant final reste celui
    // du chemin DEMANDÉ : weakly_canonical sur le chemin entier résoudrait le
    // lien symbolique final (base = cible) et O_NOFOLLOW n'aurait plus rien à
    // refuser. Tel quel, un échappement « dernier maillon = lien » échoue en
    // ELOOP dans openat2/openat ci-dessous (refus fail-closed).
    const auto dir = fs::weakly_canonical(path.parent_path().empty() ? fs::path(".") : path.parent_path(), ec);
    if (ec)
        return std::unexpected(std::format("résolution de '{}' impossible : {}", path.string(), ec.message()));
    const auto base = path.filename();
    // Chemin attendu du fichier ouvert (vérification realpath du repli ENOSYS).
    const auto attendu = (dir / base).lexically_normal();

    // Répertoire de base ouvert d'abord — le fichier est ensuite résolu SOUS
    // ce descripteur par le noyau (RESOLVE_BENEATH) : ni lien magique, ni
    // substitution entre contrôle et lecture. ATTENTION (correctif : suite
    // fonctionnelle root) : RESOLVE_IN_ROOT avec AT_FDCWD interprète un chemin
    // ABSOLU « relatif au cwd-as-root » → ENOENT sur tout chemin absolu légitime
    // (fs/namei.c : la base AT_FDCWD devient la racine de résolution). On
    // résout donc sans RESOLVE_IN_ROOT et on vérifie le descripteur ouvert par
    // realpath ci-dessous — même garantie, sans l'ambiguïté AT_FDCWD.
    std::expected<Fd, int> dirfd = std::unexpected(ENOSYS);
#ifdef SYS_openat2
    {
        struct open_how howdir{};
        howdir.flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY;
        howdir.mode = 0;
        howdir.resolve = RESOLVE_NO_MAGICLINKS;
        const int d = static_cast<int>(::syscall(SYS_openat2, AT_FDCWD, dir.c_str(), &howdir, sizeof howdir));
        if (d >= 0)
            dirfd = Fd(d);
    }
#endif
    if (!dirfd) {
        if (errno != ENOSYS)
            return std::unexpected(std::format("openat2('{}') : {}", dir.string(), std::strerror(errno)));
        // ENOSYS : repli documenté (noyau sans openat2 ou en-têtes absentes) —
        // moins strict ; la vérification realpath ci-dessous reste obligatoire.
        std::println(stderr,
                     "lfwalld : openat2 absent (ENOSYS) : repli open(O_NOFOLLOW)+fstat+realpath pour la lecture "
                     "des fichiers de confiance — moins strict, mise à jour du noyau recommandée");
        const int d = ::open(dir.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY);
        if (d < 0)
            return std::unexpected(std::format("open('{}') : {}", dir.string(), std::strerror(errno)));
        dirfd = Fd(d);
        errno = 0;
    }

    // Contrôle du répertoire de base par son PROPRE descripteur (celui qui
    // borne la suite) : mêmes attentes 8.2 que pour les ancêtres, plus la
    // vérification realpath — le descripteur doit résoudre exactement au
    // répertoire canonique attendu (une course à substitut intermédiaire est
    // refusée, fail-closed ; remplace la garantie RESOLVE_IN_ROOT retirée
    // ci-dessus).
    {
        const auto fd_path = std::format("/proc/self/fd/{}", dirfd->get());
        char resolved[PATH_MAX];
        const ssize_t n = ::readlink(fd_path.c_str(), resolved, sizeof resolved - 1);
        if (n < 0)
            return std::unexpected(std::format("readlink({}) : {} — répertoire ouvert non vérifiable, refusé (fail-closed)",
                                               fd_path, std::strerror(errno)));
        // Vue bornée par la longueur rendue : pas d'écriture d'octet sentinelle.
        const std::string_view resolved_path{resolved, static_cast<std::size_t>(n)};
        if (fs::path(resolved_path).lexically_normal() != dir.lexically_normal())
            return std::unexpected(
                std::format("le répertoire ouvert (« {} ») ne correspond pas au chemin attendu (« {} ») : substitution "
                            "détectée, refusé",
                            resolved_path, dir.string()));
    }
    struct ::stat dst{};
    if (::fstat(dirfd->get(), &dst) != 0)
        return std::unexpected(std::format("fstat('{}') : {}", dir.string(), std::strerror(errno)));
    if (!S_ISDIR(dst.st_mode))
        return std::unexpected(std::format("'{}' n'est pas un répertoire", dir.string()));
    if (dst.st_uid != 0)
        return std::unexpected(std::format("répertoire '{}' n'appartient pas à root (uid {})", dir.string(), dst.st_uid));
    if ((dst.st_mode & (S_IWGRP | S_IWOTH)) && !(dst.st_mode & S_ISVTX))
        return std::unexpected(std::format("répertoire '{}' inscriptible par le groupe ou les autres (mode {:o})",
                                           dir.string(), dst.st_mode & 07777));

    // Ouverture du fichier sous le répertoire contrôlé. O_NOFOLLOW : le nom
    // final ne peut pas être un lien symbolique.
    std::expected<Fd, int> ffd = std::unexpected(ENOSYS);
#ifdef SYS_openat2
    {
        struct open_how how{};
        how.flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW;
        how.mode = 0;
        how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
        const int f = static_cast<int>(::syscall(SYS_openat2, dirfd->get(), base.c_str(), &how, sizeof how));
        if (f >= 0)
            ffd = Fd(f);
        else if (errno != ENOSYS)
            return std::unexpected(
                std::format("openat2('{}/{}') : {}", dir.string(), base.string(), std::strerror(errno)));
    }
#endif
    if (!ffd) {
        // Repli documenté (openat2 ENOSYS) : openat(O_NOFOLLOW) + fstat, puis
        // la vérification realpath ci-dessous.
        errno = 0;
        const int f = ::openat(dirfd->get(), base.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (f < 0)
            return std::unexpected(
                std::format("openat('{}/{}') : {}", dir.string(), base.string(), std::strerror(errno)));
        ffd = Fd(f);
        // Vérification realpath : le descripteur doit résoudre exactement au
        // chemin canonique attendu (substitution = refus fail-closed). /proc
        // absent : refus — jamais de lecture non vérifiée en mode confiance.
        const auto fd_path = std::format("/proc/self/fd/{}", f);
        char resolved[PATH_MAX];
        const ssize_t n = ::readlink(fd_path.c_str(), resolved, sizeof resolved - 1);
        if (n < 0)
            return std::unexpected(std::format("readlink({}) : {} — repli sans openat2 : vérification realpath "
                                               "impossible, fichier refusé (fail-closed)",
                                               fd_path, std::strerror(errno)));
        // Vue bornée par la longueur rendue : pas d'écriture d'octet sentinelle.
        const std::string_view resolved_path{resolved, static_cast<std::size_t>(n)};
        if (fs::path(resolved_path).lexically_normal() != canon.lexically_normal())
            return std::unexpected(
                std::format("le fichier ouvert (« {} ») ne correspond pas au chemin attendu (« {} ») : "
                            "substitution détectée, refusé",
                            resolved_path, canon.string()));
    }

    // Contrôles 8.2 sur le fichier RÉELLEMENT ouvert (S6 : c'est ce fstat —
    // pas un stat préalable — qui fait foi ; la lecture suivra ce fd).
    struct ::stat st{};
    if (::fstat(ffd->get(), &st) != 0)
        return std::unexpected(std::format("fstat('{}') : {}", path.string(), std::strerror(errno)));
    if (auto why = stat_reason_file(path, st))
        return std::unexpected(std::move(*why));
    return TrustedOpen{std::move(*ffd), st};
}

} // namespace fw
