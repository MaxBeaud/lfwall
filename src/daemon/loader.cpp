#include "daemon/loader.hpp"

#include "common/fd.hpp"
#include "common/parse.hpp"

#include <algorithm>
#include <bit>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <format>
#include <set>
#include <utility>

#if LFWALL_HAVE_LIBBPF
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <time.h>
#include <unistd.h>
#endif

namespace fw::daemon {

namespace fs = std::filesystem;

fs::path default_bpf_object() {
    if (const char* p = std::getenv("LFWALL_BPF_OBJECT"); p && *p)
        return p;
    return "/usr/local/lib/lfwall/lfwall.bpf.o";
}

fs::path default_pin_dir() {
    if (const char* p = std::getenv("LFWALL_PIN_DIR"); p && *p)
        return p;
    return "/sys/fs/bpf/lfwall";
}

#if LFWALL_HAVE_LIBBPF

namespace {

constexpr std::string_view prog_name = "lfw_xdp";

std::unexpected<std::string> fail(std::string_view what, int err) {
    return std::unexpected(std::format("{} : {}", what, std::strerror(err < 0 ? -err : err)));
}

// Élément d'un set dynamique : CIDR ou port.
struct Elem {
    std::optional<lfw_lpm_key> cidr;
    std::optional<lfw_port_key> port;
};

std::expected<Elem, std::string> parse_elem(std::uint32_t set_id, ir::SetKind kind, std::string_view text) {
    Elem e;
    if (kind == ir::SetKind::Cidr) {
        auto c = net::Cidr::parse(text);
        if (!c && net::IpAddr::parse(text)) // IP nue : préfixe hôte
            c = net::Cidr::parse(std::format("{}/{}", text, net::IpAddr::parse(text)->max_prefix()));
        if (!c)
            return std::unexpected(std::format("CIDR invalide : {}", text));
        lfw_lpm_key k{};
        k.set_id = std::byteswap(set_id);
        k.family = c->addr.family == net::Family::V4 ? 4 : 6;
        k.prefixlen = LFW_LPM_FIXED_BITS + c->prefix;
        std::ranges::copy(c->addr.bytes, k.addr);
        e.cidr = k;
    } else {
        const auto p = parse_uint<lfw_u16>(text);
        if (!p)
            return std::unexpected(std::format("port invalide : {}", text));
        e.port = lfw_port_key{set_id, *p, 0};
    }
    return e;
}

class BpfLoader final : public Loader {
public:
    // Maps épinglées rangées par version d'ABI : une ancienne génération
    // incompatible n'est jamais réutilisée par erreur.
    BpfLoader(fs::path obj, fs::path pin)
        : obj_path_(std::move(obj)), pin_root_(std::move(pin)), pin_dir_(pin_root_ / std::format("v{}", LFW_ABI_VERSION)) {}
    ~BpfLoader() override {
        if (obj_)
            bpf_object__close(obj_);
    }

    std::expected<std::uint32_t, std::string> deploy(const compiler::MapImage& img, const DeployOptions&) override {
        if (const auto over = img.overflows(); !over.empty()) {
            std::string msg = "configuration hors des bornes de l'ABI :";
            for (const auto& o : over)
                msg += " " + o + ";";
            return std::unexpected(msg);
        }
        if (auto r = open(); !r)
            return std::unexpected(r.error());
        const int active_fd = fd("lfw_active");
        if (active_fd < 0)
            return std::unexpected(std::string("map lfw_active absente de l'objet BPF (ABI incompatible ?)"));
        const std::uint32_t gen = 1 - read_active(active_fd).value_or(0) % LFW_GEN_SLOTS;

        // 1. Maps internes neuves, dimensionnées au contenu (5.1).
        const auto& sz = img.sizes;
        auto chains = create(BPF_MAP_TYPE_HASH, "lfw_chains_i", sizeof(lfw_chain_key), sizeof(lfw_chain), sz.chains, 0);
        auto entries = create(BPF_MAP_TYPE_ARRAY, "lfw_entries_i", sizeof(lfw_u32), sizeof(lfw_entry), sz.entries, LFW_INNER_ARRAY_FLAGS);
        auto limits = create(BPF_MAP_TYPE_ARRAY, "lfw_limits_i", sizeof(lfw_u32), sizeof(lfw_limit), sz.limits, LFW_INNER_ARRAY_FLAGS);
        auto cidrs = create(BPF_MAP_TYPE_LPM_TRIE, "lfw_cidrs_i", sizeof(lfw_lpm_key), sizeof(lfw_u8), sz.cidrs, LFW_INNER_LPM_FLAGS);
        auto ports = create(BPF_MAP_TYPE_HASH, "lfw_ports_i", sizeof(lfw_portmap_key), sizeof(lfw_u64), sz.ports, 0);
        auto routes = create(BPF_MAP_TYPE_ARRAY, "lfw_routes_i", sizeof(lfw_u32), sizeof(lfw_route), sz.routes, LFW_INNER_ARRAY_FLAGS);
        for (const auto* m : {&chains, &entries, &limits, &cidrs, &ports, &routes})
            if (!*m)
                return std::unexpected(m->error());

        // 2. Remplissage.
        for (std::uint32_t i = 0; i < img.entries.size(); ++i)
            if (bpf_map_update_elem(entries->get(), &i, &img.entries[i], BPF_ANY))
                return fail("écriture des entrées", errno);
        for (std::uint32_t i = 0; i < img.limits.size(); ++i)
            if (img.limits[i].interval_ns && bpf_map_update_elem(limits->get(), &i, &img.limits[i], BPF_ANY))
                return fail("écriture des limites", errno);
        const lfw_u8 one = 1;
        for (const auto& k : img.cidrs)
            if (bpf_map_update_elem(cidrs->get(), &k, &one, BPF_NOEXIST))
                return fail("écriture des sets CIDR", errno);
        for (const auto& [k, bits] : img.ports)
            if (bpf_map_update_elem(ports->get(), &k, &bits, BPF_NOEXIST))
                return fail("écriture des sets de ports", errno);

        std::vector<int> ingress;
        for (const auto& c : img.chains) {
            lfw_chain_key key{0, c.hook == ir::Hook::Ingress ? LFW_INGRESS : LFW_EGRESS};
            if (!c.iface.empty()) {
                key.ifindex = if_nametoindex(c.iface.c_str());
                if (!key.ifindex)
                    return std::unexpected(std::format("interface inconnue : {}", c.iface));
            }
            if (bpf_map_update_elem(chains->get(), &key, &c.value, BPF_NOEXIST))
                return fail("écriture des chaînes", errno);
            if (c.hook == ir::Hook::Ingress)
                ingress.push_back(static_cast<int>(key.ifindex));
        }
        for (std::uint32_t i = 0; i < img.routes.size(); ++i) {
            auto r = img.routes[i].value;
            if (!img.routes[i].in_iface.empty() && !(r.in_ifindex = if_nametoindex(img.routes[i].in_iface.c_str())))
                return std::unexpected(std::format("interface d'arrivée inconnue : {}", img.routes[i].in_iface));
            if (!(r.out_ifindex = if_nametoindex(img.routes[i].via.c_str())))
                return std::unexpected(std::format("interface de sortie inconnue : {}", img.routes[i].via));
            if (bpf_map_update_elem(routes->get(), &i, &r, BPF_ANY))
                return fail("écriture des routes", errno);
        }

        // 3. Insertion dans le slot inactif : les paquets en vol lisent encore
        //    l'autre slot, rien n'est visible avant la bascule.
        const std::pair<const char*, const Fd*> families[] = {
            {"lfw_chains", &*chains}, {"lfw_entries", &*entries}, {"lfw_limits", &*limits},
            {"lfw_cidrs", &*cidrs},   {"lfw_ports", &*ports},     {"lfw_routes", &*routes},
        };
        for (const auto& [name, inner] : families) {
            const int outer = fd(name);
            const int inner_fd = inner->get();
            if (outer < 0 || bpf_map_update_elem(outer, &gen, &inner_fd, BPF_ANY))
                return fail(std::format("insertion dans {}[{}]", name, gen), outer < 0 ? ENOENT : errno);
        }

        // 4. Swap atomique : une seule écriture. Les maps internes restent
        //    référencées par les outers ; nos descripteurs se ferment ici.
        if (auto r = write_active(active_fd, gen); !r)
            return std::unexpected(r.error());
        if (auto r = attach_ingress(ingress); !r)
            return std::unexpected(r.error());
        return gen;
    }

    std::expected<void, std::string> switch_to(std::uint32_t gen) override {
        if (gen >= LFW_GEN_SLOTS)
            return std::unexpected(std::format("génération {} invalide", gen));
        const Fd active(pinned("lfw_active"));
        if (active.get() < 0)
            return std::unexpected(std::string("aucune configuration chargée (maps épinglées absentes)"));
        // Le slot doit encore contenir une génération complète.
        for (const char* name : {"lfw_chains", "lfw_entries", "lfw_limits", "lfw_cidrs", "lfw_ports", "lfw_routes"}) {
            const Fd outer(pinned(name));
            lfw_u32 id = 0;
            if (outer.get() < 0 || bpf_map_lookup_elem(outer.get(), &gen, &id) != 0)
                return std::unexpected(std::format("génération {} absente ({} vide)", gen, name));
        }
        return write_active(active.get(), gen);
    }

    std::expected<void, std::string> unload(bool force) override {
        for (const auto& [idx, name] : interfaces()) {
            __u32 id = 0;
            if (bpf_xdp_query_id(idx, 0, &id) == 0 && id && (force || is_ours(id)))
                bpf_xdp_detach(idx, 0, nullptr);
        }
        std::error_code ec;
        fs::remove_all(pin_root_, ec);
        if (ec)
            return std::unexpected(std::format("suppression de {} : {}", pin_root_.string(), ec.message()));
        return {};
    }

    std::vector<AttachStatus> status() const override {
        std::vector<AttachStatus> out;
        for (const auto& [idx, name] : interfaces()) {
            LIBBPF_OPTS(bpf_xdp_query_opts, q);
            if (bpf_xdp_query(idx, 0, &q) != 0 || !q.prog_id || !is_ours(q.prog_id))
                continue;
            out.push_back({name, ir::Hook::Ingress,
                           q.attach_mode == XDP_ATTACHED_DRV ? "XDP native (drv)" : "XDP generic (skb)",
                           "non supporté"});
        }
        return out;
    }

    std::expected<void, std::string> set_add(std::uint32_t id, ir::SetKind kind, std::string_view elem,
                                             std::optional<std::chrono::seconds> timeout) override {
        auto e = parse_elem(id, kind, elem);
        if (!e)
            return std::unexpected(e.error());
        // Même horloge que bpf_ktime_get_ns() : CLOCK_MONOTONIC.
        timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        const lfw_u64 expires = timeout ? static_cast<lfw_u64>(ts.tv_sec + timeout->count()) * 1'000'000'000ull +
                                            static_cast<lfw_u64>(ts.tv_nsec)
                                      : 0;
        const Fd m = dyn_map(kind);
        if (m.get() < 0)
            return std::unexpected(std::string("maps des sets dynamiques introuvables : configuration chargée ?"));
        const int rc = e->cidr ? bpf_map_update_elem(m.get(), &*e->cidr, &expires, BPF_ANY)
                               : bpf_map_update_elem(m.get(), &*e->port, &expires, BPF_ANY);
        if (rc)
            return errno == E2BIG || errno == ENOSPC ? std::unexpected(std::string("set plein : taille max atteinte (3.4)"))
                                                     : fail("ajout", errno);
        return {};
    }

    std::expected<void, std::string> set_remove(std::uint32_t id, ir::SetKind kind, std::string_view elem) override {
        auto e = parse_elem(id, kind, elem);
        if (!e)
            return std::unexpected(e.error());
        const Fd m = dyn_map(kind);
        if (m.get() < 0)
            return std::unexpected(std::string("maps des sets dynamiques introuvables : configuration chargée ?"));
        const int rc = e->cidr ? bpf_map_delete_elem(m.get(), &*e->cidr) : bpf_map_delete_elem(m.get(), &*e->port);
        if (rc && errno != ENOENT)
            return fail("retrait", errno);
        return {};
    }

    std::expected<void, std::string> set_flush(std::uint32_t id, ir::SetKind kind) override {
        const Fd fd_holder = dyn_map(kind);
        const int m = fd_holder.get();
        if (m < 0)
            return std::unexpected(std::string("maps des sets dynamiques introuvables"));
        // Collecte puis suppression : supprimer en itérant invaliderait le curseur.
        std::vector<std::vector<std::uint8_t>> victims;
        const std::size_t ksize = kind == ir::SetKind::Cidr ? sizeof(lfw_lpm_key) : sizeof(lfw_port_key);
        std::vector<std::uint8_t> key(ksize), next(ksize);
        void* cur = nullptr;
        // memcpy plutôt qu'un cast du tampon d'octets : pas d'aliasing strict violé.
        const std::size_t id_offset = kind == ir::SetKind::Cidr ? offsetof(lfw_lpm_key, set_id) : offsetof(lfw_port_key, set_id);
        while (bpf_map_get_next_key(m, cur, next.data()) == 0) {
            lfw_u32 set = 0;
            std::memcpy(&set, next.data() + id_offset, sizeof set);
            if (kind == ir::SetKind::Cidr)
                set = std::byteswap(set);
            if (set == id)
                victims.push_back(next);
            key = next;
            cur = key.data();
        }
        for (const auto& k : victims)
            bpf_map_delete_elem(m, k.data());
        return {};
    }

private:
    std::expected<void, std::string> open() {
        if (obj_)
            return {};
        std::error_code ec;
        fs::create_directories(pin_dir_, ec);
        obj_ = bpf_object__open_file(obj_path_.c_str(), nullptr);
        if (!obj_)
            return fail(std::format("ouverture de {}", obj_path_.string()), errno);
        // Maps épinglées : réutilisées d'un appel CLI à l'autre.
        bpf_map* map = nullptr;
        bpf_object__for_each_map(map, obj_) {
            const auto path = pin_dir_ / bpf_map__name(map);
            bpf_map__set_pin_path(map, path.c_str());
        }
        if (const int err = bpf_object__load(obj_))
            return fail("chargement du programme XDP (verifier ?)", err);
        return {};
    }

    int fd(const std::string& name) const {
        const auto* m = bpf_object__find_map_by_name(obj_, name.c_str());
        return m ? bpf_map__fd(m) : -1;
    }

    Fd pinned(const char* name) const { return Fd(bpf_obj_get((pin_dir_ / name).c_str())); }

    Fd dyn_map(ir::SetKind kind) const { return pinned(kind == ir::SetKind::Cidr ? "lfw_dyn_cidrs" : "lfw_dyn_ports"); }

    static std::optional<std::uint32_t> read_active(int active_fd) {
        std::uint32_t zero = 0, gen = 0;
        if (bpf_map_lookup_elem(active_fd, &zero, &gen))
            return std::nullopt;
        return gen;
    }

    static std::expected<void, std::string> write_active(int active_fd, std::uint32_t gen) {
        const std::uint32_t zero = 0;
        if (bpf_map_update_elem(active_fd, &zero, &gen, BPF_ANY))
            return fail("bascule de génération", errno);
        return {};
    }

    static std::expected<Fd, std::string> create(bpf_map_type type, const char* name, std::uint32_t key_size,
                                                 std::uint32_t value_size, std::uint32_t max_entries,
                                                 std::uint32_t flags) {
        LIBBPF_OPTS(bpf_map_create_opts, opts, .map_flags = flags);
        Fd f(bpf_map_create(type, name, key_size, value_size, max_entries, &opts));
        if (f.get() < 0)
            return fail(std::format("création de la map {} ({} entrées)", name, max_entries), errno);
        return f;
    }

    // Attache le programme aux interfaces couvertes par la configuration, puis
    // le détache de celles qui ne le sont plus (D17) : sans ce second temps,
    // une interface retirée de la config resterait attachée sans chaîne et
    // prendrait le `drop` par défaut du hook — coupure totale.
    std::expected<void, std::string> attach_ingress(const std::vector<int>& idx) {
        const auto* prog = bpf_object__find_program_by_name(obj_, prog_name.data());
        if (!prog)
            return std::unexpected(std::format("programme {} absent de l'objet BPF", prog_name));
        const int pfd = bpf_program__fd(prog);
        std::set<unsigned> targets;
        for (const int i : idx)
            if (i > 0)
                targets.insert(static_cast<unsigned>(i));
        if (std::ranges::contains(idx, 0)) // chaîne sans `on` : toutes les interfaces sauf lo
            for (const auto& [i, name] : interfaces())
                if (name != "lo")
                    targets.insert(i);
        for (const unsigned i : targets) {
            if (bpf_xdp_attach(static_cast<int>(i), pfd, XDP_FLAGS_DRV_MODE, nullptr) != 0 &&
                bpf_xdp_attach(static_cast<int>(i), pfd, XDP_FLAGS_SKB_MODE, nullptr) != 0)
                return fail(std::format("attachement XDP sur ifindex {}", i), errno);
        }
        for (const auto& [i, name] : interfaces()) {
            __u32 id = 0;
            if (!targets.contains(i) && bpf_xdp_query_id(static_cast<int>(i), 0, &id) == 0 && id && is_ours(id))
                bpf_xdp_detach(static_cast<int>(i), 0, nullptr);
        }
        return {};
    }

    static std::vector<std::pair<unsigned, std::string>> interfaces() {
        std::vector<std::pair<unsigned, std::string>> out;
        if (auto* list = if_nameindex()) {
            for (auto* p = list; p->if_index; ++p)
                out.emplace_back(p->if_index, p->if_name);
            if_freenameindex(list);
        }
        return out;
    }

    static bool is_ours(__u32 prog_id) {
        const int pfd = bpf_prog_get_fd_by_id(prog_id);
        if (pfd < 0)
            return false;
        bpf_prog_info info{};
        __u32 len = sizeof info;
        const bool ours = bpf_prog_get_info_by_fd(pfd, &info, &len) == 0 && prog_name.starts_with(info.name);
        ::close(pfd);
        return ours;
    }

    fs::path obj_path_, pin_root_, pin_dir_;
    bpf_object* obj_ = nullptr;
};

} // namespace

std::unique_ptr<Loader> make_loader(fs::path bpf_object, fs::path pin_dir) {
    return std::make_unique<BpfLoader>(std::move(bpf_object), std::move(pin_dir));
}

#else // !LFWALL_HAVE_LIBBPF

namespace {

class NoBpf final : public Loader {
    static std::unexpected<std::string> unavailable() {
        return std::unexpected(std::string("lfwall compilé sans libbpf : chargement noyau indisponible"));
    }

public:
    std::expected<std::uint32_t, std::string> deploy(const compiler::MapImage&, const DeployOptions&) override { return unavailable(); }
    std::expected<void, std::string> unload(bool) override { return unavailable(); }
    std::vector<AttachStatus> status() const override { return {}; }
    std::expected<void, std::string> set_add(std::uint32_t, ir::SetKind, std::string_view, std::optional<std::chrono::seconds>) override { return unavailable(); }
    std::expected<void, std::string> switch_to(std::uint32_t) override { return unavailable(); }
    std::expected<void, std::string> set_remove(std::uint32_t, ir::SetKind, std::string_view) override { return unavailable(); }
    std::expected<void, std::string> set_flush(std::uint32_t, ir::SetKind) override { return unavailable(); }
};

} // namespace

std::unique_ptr<Loader> make_loader(fs::path, fs::path) {
    return std::make_unique<NoBpf>();
}

#endif

} // namespace fw::daemon
