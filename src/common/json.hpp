#pragma once

// Valeur JSON minimale : écriture déterministe (ordre d'insertion des clés
// conservé) et lecture, pour l'IR stocké des révisions et les sorties --json.

#include <cstdint>
#include <expected>
#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace fw::json {

class Value;
using Array = std::vector<Value>;
using Object = std::vector<std::pair<std::string, Value>>;

class Value {
public:
    using Storage = std::variant<std::nullptr_t, bool, std::int64_t, std::string, Array, Object>;

    Value() : v_(nullptr) {}
    Value(std::nullptr_t) : v_(nullptr) {}
    Value(bool b) : v_(b) {}
    template <std::integral I>
        requires(!std::same_as<I, bool>)
    Value(I i) : v_(static_cast<std::int64_t>(i)) {}
    Value(std::string s) : v_(std::move(s)) {}
    Value(std::string_view s) : v_(std::string(s)) {}
    Value(const char* s) : v_(std::string(s)) {}
    Value(Array a) : v_(std::move(a)) {}
    Value(Object o) : v_(std::move(o)) {}

    [[nodiscard]] bool is_null() const noexcept { return std::holds_alternative<std::nullptr_t>(v_); }
    [[nodiscard]] bool is_bool() const noexcept { return std::holds_alternative<bool>(v_); }
    [[nodiscard]] bool is_int() const noexcept { return std::holds_alternative<std::int64_t>(v_); }
    [[nodiscard]] bool is_string() const noexcept { return std::holds_alternative<std::string>(v_); }
    [[nodiscard]] bool is_array() const noexcept { return std::holds_alternative<Array>(v_); }
    [[nodiscard]] bool is_object() const noexcept { return std::holds_alternative<Object>(v_); }

    // Accès typés : lèvent std::bad_variant_access sur un type inattendu.
    [[nodiscard]] bool as_bool() const { return std::get<bool>(v_); }
    [[nodiscard]] std::int64_t as_int() const { return std::get<std::int64_t>(v_); }
    [[nodiscard]] const std::string& as_string() const { return std::get<std::string>(v_); }
    [[nodiscard]] const Array& as_array() const { return std::get<Array>(v_); }
    [[nodiscard]] const Object& as_object() const { return std::get<Object>(v_); }
    [[nodiscard]] Array& as_array() { return std::get<Array>(v_); }
    [[nodiscard]] Object& as_object() { return std::get<Object>(v_); }

    // Objet : clé → valeur ; nullptr si absente.
    [[nodiscard]] const Value* find(std::string_view key) const;
    // Objet : clé → valeur ; Value null si absente.
    [[nodiscard]] const Value& operator[](std::string_view key) const;

    [[nodiscard]] std::string dump(bool pretty = false) const;

private:
    void dump_to(std::string& out, bool pretty, int depth) const;
    Storage v_;
};

[[nodiscard]] std::string escape(std::string_view s);
[[nodiscard]] std::expected<Value, std::string> parse(std::string_view text);

} // namespace fw::json
