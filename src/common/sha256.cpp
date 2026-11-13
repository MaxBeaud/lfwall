#include "common/sha256.hpp"

#include <algorithm>
#include <bit>
#include <cstring>
#include <span>

namespace fw {

namespace {

// Constantes K de FIPS 180-4, rondes de 1 à 64.
constexpr std::array<std::uint32_t, 64> K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

constexpr std::uint32_t rotr(std::uint32_t x, unsigned n) noexcept { return (x >> n) | (x << (32 - n)); }

// Une itération de compression (bloc de 64 octets, grand-boutiste).
// Les vues `std::span` portent leurs bornes : aucune indexation non vérifiée.
void compress(std::array<std::uint32_t, 8>& h, std::span<const std::uint8_t> p) {
    std::array<std::uint32_t, 64> w_storage{};
    std::span<std::uint32_t> w{w_storage};
    for (std::size_t i = 0; i < 16; ++i)
        w[i] = (std::uint32_t(p[4 * i]) << 24) | (std::uint32_t(p[4 * i + 1]) << 16) |
               (std::uint32_t(p[4 * i + 2]) << 8) | std::uint32_t(p[4 * i + 3]);
    for (std::size_t i = 16; i < 64; ++i) {
        const std::uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const std::uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    std::span<std::uint32_t> hv{h};
    std::uint32_t a = hv[0], b = hv[1], c = hv[2], d = hv[3], e = hv[4], f = hv[5], g = hv[6], hh = hv[7];
    for (std::size_t i = 0; i < 64; ++i) {
        const std::uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const std::uint32_t ch = (e & f) ^ (~e & g);
        const std::uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        const std::uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const std::uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    hv[0] += a; hv[1] += b; hv[2] += c; hv[3] += d; hv[4] += e; hv[5] += f; hv[6] += g; hv[7] += hh;
}

} // namespace

std::array<std::uint8_t, 32> sha256(std::span<const std::uint8_t> data) {
    std::array<std::uint32_t, 8> h = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    const std::size_t n = data.size();
    std::size_t i = 0;
    for (; i + 64 <= n; i += 64)
        compress(h, data.subspan(i, 64));

    // File (< 64 o) + bourrage 0x80 puis longueur en bits sur 64 bits
    // grand-boutiste dans le dernier bloc (FIPS 180-4, 6.2).
    std::array<std::uint8_t, 128> last_storage{};
    std::span<std::uint8_t> last{last_storage};
    const std::size_t rest = n - i;
    std::ranges::copy(data.subspan(i), last.begin());
    last[rest] = 0x80;
    const std::size_t blks = rest + 9 <= 64 ? 1 : 2;
    const std::uint64_t bits = static_cast<std::uint64_t>(n) * 8;
    for (std::size_t k = 0; k < 8; ++k)
        last[blks * 64 - 1 - k] = static_cast<std::uint8_t>(bits >> (8 * k));
    compress(h, last.first(64));
    if (blks == 2)
        compress(h, last.subspan(64, 64)); // second bloc de bourrage (file → longueur)

    std::array<std::uint8_t, 32> out_storage{};
    std::span<std::uint8_t> out{out_storage};
    for (std::size_t k = 0; k < 8; ++k)
        for (std::size_t b = 0; b < 4; ++b)
            out[4 * k + b] = static_cast<std::uint8_t>(h[k] >> (24 - 8 * b));
    return out_storage;
}

std::string sha256_hex(std::span<const std::uint8_t> data) {
    const auto d = sha256(data);
    static constexpr std::string_view hex = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (const auto b : d) {
        out.push_back(hex[b >> 4]);
        out.push_back(hex[b & 0xF]);
    }
    return out;
}

std::string sha256_hex(std::string_view data) {
    // Vue d'octets dont la taille vient de la chaîne : le span est construit
    // depuis une vue bornée (as_bytes), jamais depuis un couple pointeur/taille.
    const auto bytes = std::as_bytes(std::span{data});
    return sha256_hex(std::bit_cast<std::span<const std::uint8_t>>(bytes));
}

std::optional<std::string> normalize_sha256(std::string_view hex) {
    if (hex.size() != 64)
        return std::nullopt;
    // Casse quelconque acceptée (les outils de somme écrivent en minuscules,
    // mais un opérateur peut copier un digest en majuscules) : on normalise.
    std::string out;
    out.reserve(64);
    for (const char c : hex) {
        if (c >= '0' && c <= '9')
            out.push_back(c);
        else if (c >= 'a' && c <= 'f')
            out.push_back(c);
        else if (c >= 'A' && c <= 'F')
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        else
            return std::nullopt;
    }
    return out;
}

} // namespace fw
