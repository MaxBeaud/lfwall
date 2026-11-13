#include "common/json.hpp"

#include <algorithm>
#include <charconv>
#include <format>
#include <iterator>

namespace fw::json {

const Value* Value::find(std::string_view key) const {
    if (!is_object())
        return nullptr;
    for (const auto& [k, v] : as_object())
        if (k == key)
            return &v;
    return nullptr;
}

const Value& Value::operator[](std::string_view key) const {
    static const Value null;
    const auto* v = find(key);
    return v ? *v : null;
}

std::string escape(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 2);
    out += '"';
    for (const char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (static_cast<unsigned char>(c) < 0x20)
                out += std::format("\\u{:04x}", static_cast<unsigned>(c));
            else
                out += c;
        }
    }
    out += '"';
    return out;
}

std::string Value::dump(bool pretty) const {
    std::string out;
    dump_to(out, pretty, 0);
    return out;
}

void Value::dump_to(std::string& out, bool pretty, int depth) const {
    const auto newline = [&](int d) {
        if (pretty) {
            out += '\n';
            out.append(static_cast<std::size_t>(d) * 2, ' ');
        }
    };
    std::visit(
        [&]<typename T>(const T& v) {
            if constexpr (std::same_as<T, std::nullptr_t>) {
                out += "null";
            } else if constexpr (std::same_as<T, bool>) {
                out += v ? "true" : "false";
            } else if constexpr (std::same_as<T, std::int64_t>) {
                out += std::to_string(v);
            } else if constexpr (std::same_as<T, std::string>) {
                out += escape(v);
            } else if constexpr (std::same_as<T, Array>) {
                // Les tableaux de scalaires restent sur une ligne : diffs lisibles.
                const bool flat = std::ranges::none_of(v, [](const Value& e) {
                    return e.is_array() || e.is_object();
                });
                out += '[';
                for (std::size_t i = 0; i < v.size(); ++i) {
                    if (i)
                        out += pretty && flat ? ", " : ",";
                    if (!flat)
                        newline(depth + 1);
                    v[i].dump_to(out, pretty, depth + 1);
                }
                if (!flat && !v.empty())
                    newline(depth);
                out += ']';
            } else {
                out += '{';
                for (std::size_t i = 0; i < v.size(); ++i) {
                    if (i)
                        out += ',';
                    newline(depth + 1);
                    out += escape(v[i].first);
                    out += pretty ? ": " : ":";
                    v[i].second.dump_to(out, pretty, depth + 1);
                }
                if (!v.empty())
                    newline(depth);
                out += '}';
            }
        },
        v_);
}

namespace {

class Reader {
public:
    explicit Reader(std::string_view s) : s_(s) {}

    std::expected<Value, std::string> document() {
        auto v = value();
        if (!v)
            return v;
        skip_ws();
        if (pos_ != s_.size())
            return fail("données après la valeur JSON");
        return v;
    }

private:
    std::unexpected<std::string> fail(std::string_view what) const {
        return std::unexpected(std::format("JSON invalide à l'octet {} : {}", pos_, what));
    }

    void skip_ws() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\n' || s_[pos_] == '\r' || s_[pos_] == '\t'))
            ++pos_;
    }

    bool consume(std::string_view lit) {
        if (s_.substr(pos_).starts_with(lit)) {
            pos_ += lit.size();
            return true;
        }
        return false;
    }

    // Profondeur bornée : un document hostile ne doit pas épuiser la pile.
    static constexpr int max_depth = 64;

    std::expected<Value, std::string> nested(auto&& production) {
        if (depth_ >= max_depth)
            return fail("imbrication trop profonde");
        ++depth_;
        auto v = production();
        --depth_;
        return v;
    }

    std::expected<Value, std::string> value() {
        skip_ws();
        if (pos_ >= s_.size())
            return fail("fin inattendue");
        switch (s_[pos_]) {
        case '{': return nested([&] { return object(); });
        case '[': return nested([&] { return array(); });
        case '"': {
            auto s = string();
            if (!s)
                return std::unexpected(s.error());
            return Value(std::move(*s));
        }
        case 't': if (consume("true")) return Value(true); break;
        case 'f': if (consume("false")) return Value(false); break;
        case 'n': if (consume("null")) return Value(nullptr); break;
        default: return number();
        }
        return fail("littéral inconnu");
    }

    std::expected<Value, std::string> number() {
        std::int64_t n = 0;
        // Sous-vue bornée : pas d'arithmétique de pointeur sur le tampon.
        const auto rest = s_.substr(pos_);
        const auto [end, ec] = std::from_chars(rest.begin(), rest.end(), n);
        if (ec != std::errc{})
            return fail("nombre entier attendu");
        pos_ += static_cast<std::size_t>(std::distance(rest.begin(), end));
        return Value(n);
    }

    std::expected<std::string, std::string> string() {
        ++pos_; // '"'
        std::string out;
        while (pos_ < s_.size() && s_[pos_] != '"') {
            char c = s_[pos_++];
            if (c == '\\') {
                if (pos_ >= s_.size())
                    return fail("échappement tronqué");
                switch (const char e = s_[pos_++]) {
                case 'n': c = '\n'; break;
                case 'r': c = '\r'; break;
                case 't': c = '\t'; break;
                case 'u': {
                    unsigned cp = 0;
                    // Sous-vue bornée (substr écrête à la taille disponible).
                    const auto hex = s_.substr(pos_, 4);
                    const auto [end, ec] = std::from_chars(hex.begin(), hex.end(), cp, 16);
                    if (ec != std::errc{} || cp > 0x7F)
                        return fail("\\u hors ASCII non supporté");
                    pos_ += static_cast<std::size_t>(std::distance(hex.begin(), end));
                    c = static_cast<char>(cp);
                    break;
                }
                default: c = e;
                }
            }
            out += c;
        }
        if (pos_ >= s_.size())
            return fail("chaîne non terminée");
        ++pos_;
        return out;
    }

    std::expected<Value, std::string> array() {
        ++pos_;
        Array a;
        skip_ws();
        if (consume("]"))
            return Value(std::move(a));
        while (true) {
            auto v = value();
            if (!v)
                return v;
            a.push_back(std::move(*v));
            skip_ws();
            if (consume("]"))
                return Value(std::move(a));
            if (!consume(","))
                return fail("',' ou ']' attendu");
        }
    }

    std::expected<Value, std::string> object() {
        ++pos_;
        Object o;
        skip_ws();
        if (consume("}"))
            return Value(std::move(o));
        while (true) {
            skip_ws();
            if (pos_ >= s_.size() || s_[pos_] != '"')
                return fail("clé attendue");
            auto k = string();
            if (!k)
                return std::unexpected(k.error());
            skip_ws();
            if (!consume(":"))
                return fail("':' attendu");
            auto v = value();
            if (!v)
                return v;
            o.emplace_back(std::move(*k), std::move(*v));
            skip_ws();
            if (consume("}"))
                return Value(std::move(o));
            if (!consume(","))
                return fail("',' ou '}' attendu");
        }
    }

    std::string_view s_;
    std::size_t pos_ = 0;
    int depth_ = 0;
};

} // namespace

std::expected<Value, std::string> parse(std::string_view text) {
    return Reader(text).document();
}

} // namespace fw::json
