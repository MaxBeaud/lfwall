#include "daemon/state.hpp"

#include "common/files.hpp"
#include "common/net.hpp"
#include "common/parse.hpp"
#include "daemon/dns_resolver.hpp"

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <format>
#include <fstream>
#include <map>
#include <ranges>
#include <sstream>

namespace fw::daemon {

namespace fs = std::filesystem;

namespace {

std::expected<json::Value, std::string> read_json(const fs::path& p) {
    return read_file(p).and_then([](const std::string& text) { return json::parse(text); });
}

// Répertoire privé (8.2) : 0700, quel que soit l'umask.
std::expected<void, std::string> private_dir(const fs::path& dir) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (!ec)
        fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace, ec);
    if (ec)
        return std::unexpected(std::format("création de {} : {}", dir.string(), ec.message()));
    return {};
}

// Écriture atomique et durable : fichier temporaire 0600, fsync, rename.
std::expected<void, std::string> write_json(const fs::path& p, const json::Value& v) {
    if (auto d = private_dir(p.parent_path()); !d)
        return d;
    const auto tmp = fs::path(p).concat(".tmp");
    const Fd f(::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (f.get() < 0)
        return std::unexpected(std::format("écriture impossible : {} ({})", tmp.string(), std::strerror(errno)));
    const auto text = v.dump(true) + '\n';
    for (std::size_t done = 0; done < text.size();) {
        // Sous-vue bornée du reste à écrire : pas d'arithmétique de pointeur.
        const auto rest = std::string_view{text}.substr(done);
        const auto n = ::write(f.get(), rest.data(), rest.size());
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return std::unexpected(std::format("écriture impossible : {} ({})", tmp.string(), std::strerror(errno)));
        done += static_cast<std::size_t>(n);
    }
    if (::fsync(f.get()) != 0)
        return std::unexpected(std::format("fsync de {} : {}", tmp.string(), std::strerror(errno)));
    std::error_code ec;
    fs::rename(tmp, p, ec);
    if (ec)
        return std::unexpected(std::format("renommage de {} : {}", tmp.string(), ec.message()));
    return {};
}

} // namespace

json::Value request_json(const LoadRequest& r) {
    return json::Object{{"file", r.file}, {"root", r.root}, {"routeset", r.routeset},
                        {"script", r.script}, {"offload", r.offload}};
}

LoadRequest request_from(const json::Value& v) {
    return {v["file"].as_string(), v["root"].as_string(), v["routeset"].as_string(), v["script"].as_string(),
            v["offload"].as_bool()};
}

namespace {

json::Value names_json(const std::vector<std::string>& s) {
    json::Array a;
    for (const auto& x : s)
        a.emplace_back(x);
    return a;
}

std::vector<std::string> names_from(const json::Value& v) {
    std::vector<std::string> s;
    if (v.is_array())
        for (const auto& x : v.as_array())
            s.push_back(x.as_string());
    return s;
}

fs::path rev_path(const fs::path& dir, std::uint32_t n) {
    return dir / "revisions" / std::format("{:06}.json", n);
}

} // namespace

fs::path default_state_dir() {
    if (const char* d = std::getenv("LFWALL_STATE_DIR"); d && *d)
        return d;
    return "/var/lib/lfwall";
}

std::expected<State, std::string> Store::state() const {
    const auto p = dir_ / "state.json";
    if (!fs::exists(p))
        return State{};
    auto v = read_json(p);
    if (!v)
        return std::unexpected(v.error());
    try {
        State s;
        s.active = static_cast<std::uint32_t>((*v)["active"].as_int());
        s.generation = static_cast<std::uint32_t>((*v)["generation"].as_int());
        if (const auto* last = v->find("last"); last && !last->is_null())
            s.last = request_from(*last);
        s.extra_rulesets = names_from((*v)["extra_rulesets"]);
        s.extra_routesets = names_from((*v)["extra_routesets"]);
        if (const auto* slots = v->find("slots"); slots && slots->is_array())
            for (std::size_t i = 0; i < std::min(slots->as_array().size(), s.slots.size()); ++i)
                s.slots[i] = static_cast<std::uint32_t>(slots->as_array()[i].as_int());
        if (const auto* canary = v->find("canary"); canary && !canary->is_null()) {
            CanaryState c;
            c.revision = static_cast<std::uint32_t>((*canary)["revision"].as_int());
            c.generation = static_cast<std::uint32_t>((*canary)["generation"].as_int());
            c.ifaces = names_from((*canary)["ifaces"]);
            c.request = request_from((*canary)["request"]);
            s.canary = std::move(c);
        }
        return s;
    } catch (const std::exception&) {
        return std::unexpected(std::format("état corrompu : {}", p.string()));
    }
}

std::expected<void, std::string> Store::save(const State& s) const {
    json::Value canary_val(nullptr);
    if (s.canary) {
        canary_val = json::Object{
            {"revision", s.canary->revision},
            {"generation", s.canary->generation},
            {"ifaces", names_json(s.canary->ifaces)},
            {"request", request_json(s.canary->request)},
        };
    }
    return write_json(dir_ / "state.json",
                      json::Object{
                          {"schema", 1},
                          {"active", s.active},
                          {"generation", s.generation},
                          {"slots", json::Array{s.slots[0], s.slots[1]}},
                          {"last", s.last ? request_json(*s.last) : json::Value(nullptr)},
                          {"extra_rulesets", names_json(s.extra_rulesets)},
                          {"extra_routesets", names_json(s.extra_routesets)},
                          {"canary", std::move(canary_val)},
                      });
}

namespace {

std::uint64_t now_wall_seconds() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    const auto s = std::chrono::duration_cast<std::chrono::seconds>(now).count();
    return s > 0 ? static_cast<std::uint64_t>(s) : 0;
}

} // namespace

std::string canonicalize_dyn_elem(ir::SetKind kind, std::string_view elem) {
    if (kind == ir::SetKind::Cidr) {
        if (const auto host = parse_domain_elem(elem))
            return std::format("domain:{}", *host);
        if (const auto c = net::Cidr::parse(elem))
            return c->to_string();
        if (const auto ip = net::IpAddr::parse(elem))
            return net::Cidr{*ip, static_cast<std::uint8_t>(ip->max_prefix())}.to_string();
    } else if (kind == ir::SetKind::Port) {
        if (const auto p = parse_uint<std::uint16_t>(elem))
            return std::to_string(*p);
    }
    return std::string(elem);
}

std::expected<DynSetMap, std::string> Store::dyn_sets() const {
    const auto p = dir_ / "dyn_sets.json";
    if (!fs::exists(p))
        return DynSetMap{};
    auto v = read_json(p);
    if (!v)
        return std::unexpected(v.error());
    try {
        DynSetMap out;
        if (const auto* sets = v->find("sets"); sets && sets->is_object()) {
            for (const auto& [name, arr] : sets->as_object()) {
                if (!arr.is_array())
                    continue;
                auto& entries = out[name];
                for (const auto& item : arr.as_array()) {
                    if (!item.is_object())
                        continue;
                    DynSetEntry e;
                    e.elem = item["elem"].as_string();
                    if (const auto* exp = item.find("expires_at"); exp && exp->is_int()) {
                        const auto raw = exp->as_int();
                        e.expires_at = raw > 0 ? static_cast<std::uint64_t>(raw) : 0;
                    }
                    if (!e.elem.empty())
                        entries.push_back(std::move(e));
                }
            }
        }
        return out;
    } catch (const std::exception&) {
        return std::unexpected(std::format("dyn_sets corrompu : {}", p.string()));
    }
}

std::expected<void, std::string> Store::save_dyn_sets(const DynSetMap& m) const {
    json::Object sets;
    for (const auto& [name, entries] : m) {
        if (entries.empty())
            continue;
        json::Array arr;
        for (const auto& e : entries) {
            arr.push_back(json::Object{
                {"elem", e.elem},
                {"expires_at", static_cast<std::int64_t>(e.expires_at)},
            });
        }
        sets.emplace_back(name, std::move(arr));
    }
    return write_json(dir_ / "dyn_sets.json", json::Object{{"schema", 1}, {"sets", std::move(sets)}});
}

std::expected<void, std::string> Store::dyn_set_add(const std::string& set, ir::SetKind kind, std::string_view elem,
                                                    std::optional<std::chrono::seconds> timeout) const {
    auto m = dyn_sets();
    if (!m)
        return std::unexpected(m.error());
    const auto now = now_wall_seconds();
    const std::uint64_t expires_at =
        (timeout && timeout->count() > 0) ? now + static_cast<std::uint64_t>(timeout->count()) : 0;
    const auto canon = canonicalize_dyn_elem(kind, elem);
    auto& entries = (*m)[set];
    std::erase_if(entries, [&](const DynSetEntry& e) {
        return e.elem == canon || (e.expires_at != 0 && e.expires_at <= now);
    });
    entries.push_back(DynSetEntry{.elem = canon, .expires_at = expires_at});
    return save_dyn_sets(*m);
}

std::expected<void, std::string> Store::dyn_set_remove(const std::string& set, ir::SetKind kind,
                                                       std::string_view elem) const {
    auto m = dyn_sets();
    if (!m)
        return std::unexpected(m.error());
    const auto it = m->find(set);
    if (it == m->end())
        return {};
    const auto canon = canonicalize_dyn_elem(kind, elem);
    std::erase_if(it->second, [&](const DynSetEntry& e) { return e.elem == canon || e.elem == elem; });
    if (it->second.empty())
        m->erase(it);
    return save_dyn_sets(*m);
}

std::expected<void, std::string> Store::dyn_set_flush(const std::string& set) const {
    auto m = dyn_sets();
    if (!m)
        return std::unexpected(m.error());
    if (m->erase(set) == 0)
        return {};
    return save_dyn_sets(*m);
}

std::expected<Fd, std::string> Store::lock() const {
    if (auto d = private_dir(dir_); !d)
        return std::unexpected(d.error());
    const auto path = dir_ / "lock";
    Fd f(::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));
    if (!f)
        return std::unexpected(std::format("verrou {} : {}", path.string(), std::strerror(errno)));
    while (::flock(f.get(), LOCK_EX) != 0)
        if (errno != EINTR)
            return std::unexpected(std::format("verrou {} : {}", path.string(), std::strerror(errno)));
    return f;
}

void Store::prune(std::size_t keep, std::span<const std::uint32_t> protect) const {
    const auto revs = revisions();
    if (revs.size() <= keep)
        return;
    std::uint32_t canary_rev = 0;
    if (const auto st = state(); st && st->canary)
        canary_rev = st->canary->revision;
    std::error_code ec;
    for (const auto n : revs | std::views::take(revs.size() - keep))
        if (!std::ranges::contains(protect, n) && n != canary_rev)
            fs::remove(rev_path(dir_, n), ec);
}

std::vector<std::uint32_t> Store::revisions() const {
    std::vector<std::uint32_t> out;
    std::error_code ec;
    for (const auto& e : fs::directory_iterator(dir_ / "revisions", ec))
        if (e.path().extension() == ".json")
            if (const auto n = parse_uint<std::uint32_t>(e.path().stem().string()))
                out.push_back(*n);
    std::ranges::sort(out);
    return out;
}

std::expected<Revision, std::string> Store::add(const LoadRequest& req, const ir::Config& cfg) const {
    const auto revs = revisions();
    Revision r{
        .number = revs.empty() ? 1 : revs.back() + 1,
        .created = std::format("{:%FT%TZ}", std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now())),
        .request = req,
        .config = cfg,
    };
    const auto w = write_json(rev_path(dir_, r.number), json::Object{
                                                            {"revision", r.number},
                                                            {"created", r.created},
                                                            {"request", request_json(req)},
                                                            {"ir", ir::to_json(cfg)},
                                                        });
    if (!w)
        return std::unexpected(w.error());
    return r;
}

std::expected<Revision, std::string> Store::revision(std::uint32_t n) const {
    auto v = read_json(rev_path(dir_, n));
    if (!v)
        return std::unexpected(std::format("révision {} introuvable", n));
    try {
        auto cfg = ir::from_json((*v)["ir"]);
        if (!cfg)
            return std::unexpected(cfg.error());
        return Revision{n, (*v)["created"].as_string(), request_from((*v)["request"]), std::move(*cfg)};
    } catch (const std::exception&) {
        return std::unexpected(std::format("révision {} corrompue", n));
    }
}

Diff diff(const ir::Config& before, const ir::Config& after) {
    // Clé : chaîne/nom (ou route/nom) ; contenu : JSON sans id ni position.
    const auto index = [](const ir::Config& c) {
        std::map<std::string, std::string> m;
        const auto strip = [](json::Value v) {
            auto& o = v.as_object();
            std::erase_if(o, [](const auto& kv) { return kv.first == "id" || kv.first == "loc"; });
            return v.dump();
        };
        const auto full = ir::to_json(c);
        for (const auto& ch : full["chains"].as_array())
            for (const auto& r : ch["rules"].as_array())
                m[std::format("{}/{}", ch["name"].as_string(), r["name"].as_string())] += strip(r);
        for (const auto& r : full["routes"].as_array())
            m[std::format("route/{}", r["name"].as_string())] += strip(r);
        return m;
    };
    const auto a = index(before), b = index(after);
    Diff d;
    for (const auto& [k, v] : b) {
        const auto it = a.find(k);
        if (it == a.end())
            d.added.push_back(k);
        else if (it->second != v)
            d.changed.push_back(k);
    }
    for (const auto& [k, _] : a)
        if (!b.contains(k))
            d.removed.push_back(k);
    return d;
}

} // namespace fw::daemon
