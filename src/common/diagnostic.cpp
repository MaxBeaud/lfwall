#include "common/diagnostic.hpp"

#include <algorithm>
#include <ranges>
#include <tuple>
#include <utility>

namespace fw {

std::string SourceLoc::to_string() const {
    return std::format("{}:{}:{}", file.empty() ? "<inconnu>" : file, line, column);
}

std::string code_label(Code c) {
    const auto n = std::to_underlying(c);
    return is_warning(c) ? std::format("W{:03}", n - 200) : std::format("E{:03}", n);
}

std::string Diagnostic::format() const {
    auto out = std::format("{} — {} — {}", loc.to_string(), code_label(code), message);
    if (!suggestion.empty())
        out += std::format(" ({})", suggestion);
    return out;
}

void Diagnostics::error(SourceLoc loc, Code code, std::string message, std::string suggestion) {
    add({std::move(loc), code, std::move(message), std::move(suggestion)});
}

void Diagnostics::warning(SourceLoc loc, Code code, std::string message, std::string suggestion) {
    add({std::move(loc), code, std::move(message), std::move(suggestion)});
}

void Diagnostics::add(Diagnostic d) {
    if (d.severity() == Severity::Error) {
        const auto same_file = std::ranges::count_if(items_, [&](const Diagnostic& x) {
            return x.severity() == Severity::Error && x.loc.file == d.loc.file;
        });
        // Le décompte global reste exact même si le diagnostic est écarté :
        // un fichier au-delà du plafond reste en erreur.
        ++error_count_;
        if (static_cast<std::size_t>(same_file) >= max_per_file)
            return;
    }
    // Déduplication : deux règles de récupération peuvent signaler le même point.
    if (std::ranges::contains(items_, std::tie(d.loc, d.code, d.message), [](const Diagnostic& x) {
            return std::tie(x.loc, x.code, x.message);
        }))
        return;
    items_.push_back(std::move(d));
}

void Diagnostics::append(const Diagnostics& other) {
    for (const auto& d : other.items_)
        add(d);
    // Erreurs écartées par le plafond de l'autre collecteur.
    error_count_ += other.error_count_ - static_cast<std::size_t>(std::ranges::count_if(
                                             other.items_, [](const Diagnostic& d) {
                                                 return d.severity() == Severity::Error;
                                             }));
}

std::vector<Diagnostic> Diagnostics::sorted() const {
    auto out = items_;
    std::ranges::stable_sort(out, {}, [](const Diagnostic& d) {
        return std::tie(d.loc.file, d.loc.line, d.loc.column);
    });
    return out;
}

std::size_t edit_distance(std::string_view a, std::string_view b) {
    std::vector<std::size_t> prev(b.size() + 1), cur(b.size() + 1);
    std::ranges::copy(std::views::iota(std::size_t{0}, b.size() + 1), prev.begin());
    for (std::size_t i = 1; i <= a.size(); ++i) {
        cur[0] = i;
        for (std::size_t j = 1; j <= b.size(); ++j) {
            const std::size_t subst = prev[j - 1] + (a[i - 1] == b[j - 1] ? 0 : 1);
            cur[j] = std::min({prev[j] + 1, cur[j - 1] + 1, subst});
        }
        std::swap(prev, cur);
    }
    return prev[b.size()];
}

} // namespace fw
