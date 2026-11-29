#include "daemon/loader.hpp"

#include "common/fd.hpp"
#include "common/parse.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <format>
#include <fstream>
#include <print>
#include <set>
#include <span>
#include <string_view>
#include <utility>

#if LFWALL_HAVE_LIBBPF
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/if_addr.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <arpa/inet.h>
#include <linux/if_link.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#endif

namespace fw::daemon {

namespace fs = std::filesystem;

// LIBBPF_OPTS contient un memset(&opts, 0, sizeof opts) : la borne est
// structurelle (sizeof du type), mais -Wunsafe-buffer-usage le signale.
// LFW_OPTS isole cette expansion dans une région explicitement sûre, sans
// désactiver l'avertissement ailleurs.
#define LFW_OPTS(TYPE, NAME, ...)                                                                  \
    _Pragma("clang unsafe_buffer_usage begin")                                                     \
    LIBBPF_OPTS(TYPE, NAME, __VA_ARGS__)                                                           \
    _Pragma("clang unsafe_buffer_usage end")

// Pilote de l'interface via ETHTOOL_GDRVINFO (ioctl : netns-correct, contrairement
// à /sys/class/net qui reflète le netns initial) : true si c'est une veth.
static bool is_veth_driver(const char* ifname) {
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return false;
    struct {
        struct ethtool_drvinfo info;
        char buf[64];
    } req = {};
    req.info.cmd = ETHTOOL_GDRVINFO;
    struct ifreq ifr = {};
    // Copie bornée du nom d'interface ; ifr est nul-initialisé, donc terminé.
    std::ranges::copy(std::string_view{ifname}.substr(0, IFNAMSIZ - 1), ifr.ifr_name);
    req.info.cmd = ETHTOOL_GDRVINFO;
    ifr.ifr_data = reinterpret_cast<char*>(&req.info);
    const int rc = ioctl(fd, SIOCETHTOOL, &ifr);
    close(fd);
    return rc == 0 && std::string_view{req.info.driver} == "veth";
}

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

constexpr std::string_view xdp_prog = "lfw_xdp";
constexpr std::string_view tc_prog = "lfw_tc_egress";

// Diagnostic d'attachement (LFWALL_DEBUG_ATTACH=1) : un ifindex attaché sans
// être couvert par une chaîne — ou l'inverse — devient visible sur stderr.
bool debug_attach() {
    static const bool on = [] {
        const char* e = std::getenv("LFWALL_DEBUG_ATTACH");
        return e && *e && std::string_view{e} != "0";
    }();
    return on;
}

std::string ifaces_text(const std::set<unsigned>& s) {
    std::string out;
    for (const unsigned i : s) {
        char n[IFNAMSIZ] = {};
        if (!if_indextoname(i, n))
            std::snprintf(n, sizeof n, "?");
        out += std::format("{}({}) ", n, i);
    }
    return out;
}

std::unexpected<std::string> fail(std::string_view what, int err) {
    return std::unexpected(std::format("{} : {}", what, std::strerror(err < 0 ? -err : err)));
}

// Adresse IP en texte (diagnostics) — v4 pointée, v6 hexadécimal groupé.
std::string ip_text(std::uint8_t family, std::span<const std::uint8_t> a) {
    char buf[INET6_ADDRSTRLEN] = {};
    if (family == 4) {
        in_addr a4{};
        const auto src = a.first(4);
        std::copy(src.begin(), src.end(), reinterpret_cast<std::uint8_t*>(&a4));
        return inet_ntop(AF_INET, &a4, buf, sizeof buf);
    }
    in6_addr a6{};
    const auto src = a.first(16);
    std::copy(src.begin(), src.end(), reinterpret_cast<std::uint8_t*>(&a6));
    return inet_ntop(AF_INET6, &a6, buf, sizeof buf);
}

// MAC d'un voisin exact (RTM_GETNEIGH avec NDA_DST, sur l'interface de
// sortie du next-hop — le noyau l'exige). nullopt : absent, sans adresse
// link-layer, ou en cours de résolution (INCOMPLETE/FAILED).
std::optional<std::array<std::uint8_t, 6>> neighbor_mac(std::uint8_t family, std::span<const std::uint8_t> addr,
                                                        std::uint32_t ifindex) {
    const Fd nl(::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE));
    if (!nl)
        return std::nullopt;
    const int af = family == 4 ? AF_INET : AF_INET6;
    const std::size_t alen = family == 4 ? 4 : 16;
    struct {
        nlmsghdr nh;
        ndmsg nd;
        rtattr rta;
        char dst[16];
    } req{};
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof req.nd) + RTA_LENGTH(alen);
    req.nh.nlmsg_type = RTM_GETNEIGH;
    req.nh.nlmsg_flags = NLM_F_REQUEST;
    req.nh.nlmsg_seq = 1;
    req.nd.ndm_family = af;
    req.nd.ndm_ifindex = static_cast<int>(ifindex);
    req.rta.rta_type = NDA_DST;
    req.rta.rta_len = RTA_LENGTH(alen);
    {
        // Borne prouvée : alen ≤ 16 et req.dst fait 16 octets. RTA_DATA est une
        // macro netlink (arithmétique de pointeur sur un champ de req).
#pragma clang unsafe_buffer_usage begin
        const auto src = addr.first(alen);
        std::copy(src.begin(), src.end(), static_cast<char*>(RTA_DATA(&req.rta)));
#pragma clang unsafe_buffer_usage end
    }
    if (::send(nl.get(), &req, req.nh.nlmsg_len, 0) < 0)
        return std::nullopt;

    // Délai court : la réponse du noyau est immédiate ; ne jamais pendre.
    timeval tv{.tv_sec = 1, .tv_usec = 0};
    ::setsockopt(nl.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    // Réponse unique à une requête exacte (une entrée, NLMSG_ERROR, ou rien).
    alignas(NLMSG_ALIGNTO) std::array<char, 8192> buf;
    const ssize_t n = ::recv(nl.get(), buf.data(), buf.size(), 0);
    if (n <= 0)
        return std::nullopt;
    ssize_t remaining = n;
    // Parcours netlink : les macros NLMSG_*/RTA_* font de l'arithmétique de
    // pointeur et bornent elles-mêmes chaque accès (NLMSG_OK/RTA_OK) — c'est
    // l'API du noyau, pas une zone non vérifiée de notre fait.
#pragma clang unsafe_buffer_usage begin
    for (nlmsghdr* nh = reinterpret_cast<nlmsghdr*>(buf.data()); NLMSG_OK(nh, remaining);
         nh = NLMSG_NEXT(nh, remaining)) {
        if (nh->nlmsg_type == NLMSG_DONE || nh->nlmsg_type == NLMSG_ERROR)
            return std::nullopt;
        if (nh->nlmsg_type != RTM_NEWNEIGH)
            continue;
        if (NLMSG_PAYLOAD(nh, 0) < static_cast<int>(NLMSG_ALIGN(sizeof(ndmsg))))
            continue; // message tronqué : ndm_family ne serait pas dans les bornes
        const auto* nd = static_cast<const ndmsg*>(NLMSG_DATA(nh));
        if (nd->ndm_family != af)
            continue;
        int al = RTM_PAYLOAD(nh);
        // IFLA_RTA suppose ifinfomsg (16 o) : l'offset des attributs d'une
        // réponse neighbor démarre à NLMSG_ALIGN(sizeof ndmsg) (12 o).
        const auto* base = reinterpret_cast<const char*>(nd) + NLMSG_ALIGN(sizeof *nd);
        for (rtattr* rta = reinterpret_cast<rtattr*>(const_cast<char*>(base)); RTA_OK(rta, al); rta = RTA_NEXT(rta, al)) {
            if (rta->rta_type == NDA_LLADDR && RTA_PAYLOAD(rta) == 6) {
                std::array<std::uint8_t, 6> mac{};
                std::memcpy(mac.data(), RTA_DATA(rta), 6);
                return mac;
            }
        }
    }
#pragma clang unsafe_buffer_usage end
    return std::nullopt;
}

// First IPv4 address of an interface (RTM_GETADDR multi-part dump, preferring
// IFA_LOCAL over IFA_ADDRESS for point-to-point/tunnel links). Re-read at each
// deploy for `masquerade` (SPEC 10.2). Returns nullopt if no IPv4 exists.
std::optional<std::array<std::uint8_t, 4>> interface_v4(std::uint32_t ifindex) {
    const Fd nl(::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE));
    if (!nl)
        return std::nullopt;
    struct {
        nlmsghdr nh;
        ifaddrmsg ifa;
    } req{};
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof req.ifa);
    req.nh.nlmsg_type = RTM_GETADDR;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nh.nlmsg_seq = 1;
    req.ifa.ifa_family = AF_INET;
    req.ifa.ifa_index = static_cast<int>(ifindex);
    if (::send(nl.get(), &req, req.nh.nlmsg_len, 0) < 0)
        return std::nullopt;

    timeval tv{.tv_sec = 1, .tv_usec = 0};
    ::setsockopt(nl.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    alignas(NLMSG_ALIGNTO) std::array<char, 16384> buf;
    for (;;) {
        const ssize_t n = ::recv(nl.get(), buf.data(), buf.size(), 0);
        if (n <= 0)
            return std::nullopt;
        ssize_t remaining = n;
        bool done = false;
#pragma clang unsafe_buffer_usage begin
        for (nlmsghdr* nh = reinterpret_cast<nlmsghdr*>(buf.data()); NLMSG_OK(nh, remaining);
             nh = NLMSG_NEXT(nh, remaining)) {
            if (nh->nlmsg_type == NLMSG_DONE || nh->nlmsg_type == NLMSG_ERROR) {
                done = true;
                break;
            }
            if (nh->nlmsg_type != RTM_NEWADDR)
                continue;
            if (NLMSG_PAYLOAD(nh, 0) < static_cast<int>(NLMSG_ALIGN(sizeof(ifaddrmsg))))
                continue;
            const auto* ifa = static_cast<const ifaddrmsg*>(NLMSG_DATA(nh));
            if (ifa->ifa_index != ifindex || ifa->ifa_family != AF_INET)
                continue;
            int al = static_cast<int>(IFA_PAYLOAD(nh));
            std::optional<std::array<std::uint8_t, 4>> fallback_addr;
            for (rtattr* rta = IFA_RTA(ifa); RTA_OK(rta, al); rta = RTA_NEXT(rta, al)) {
                if (RTA_PAYLOAD(rta) != 4)
                    continue;
                if (rta->rta_type == IFA_LOCAL) {
                    std::array<std::uint8_t, 4> v4{};
                    std::memcpy(v4.data(), RTA_DATA(rta), 4);
                    return v4;
                }
                if (rta->rta_type == IFA_ADDRESS && !fallback_addr) {
                    std::array<std::uint8_t, 4> v4{};
                    std::memcpy(v4.data(), RTA_DATA(rta), 4);
                    fallback_addr = v4;
                }
            }
            if (fallback_addr)
                return fallback_addr;
        }
#pragma clang unsafe_buffer_usage end
        if (done)
            break;
    }
    return std::nullopt;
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
        if (c && net::Cidr::has_host_bits(text))
            return std::unexpected(std::format("CIDR avec bits d'hôte non nuls : {} (vouliez-vous {} ?)", text, c->to_string()));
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
    // `meta` : répertoire sur un système de fichiers ordinaire (le répertoire
    // d'état du démon) ; bpffs n'accepte que des objets BPF épinglés.
    BpfLoader(std::string elf, fs::path pin, fs::path meta)
        : elf_(std::move(elf)), pin_root_(std::move(pin)), meta_dir_(std::move(meta)),
          pin_dir_(pin_root_ / std::format("v{}", LFW_ABI_VERSION)) {}
    ~BpfLoader() override {
        if (obj_)
            bpf_object__close(obj_);
    }

    std::expected<std::uint32_t, std::string> deploy(const compiler::MapImage& img, const DeployOptions& opts) override {
        if (const auto over = img.overflows(); !over.empty()) {
            std::string msg = "configuration hors des bornes de l'ABI :";
            for (const auto& o : over)
                msg += " " + o + ";";
            return std::unexpected(msg);
        }
        const bool is_canary = !opts.only_ifaces.empty();
        std::set<unsigned> canary_ifindices;
        if (is_canary) {
            for (const auto& ifname : opts.only_ifaces) {
                if (ifname.empty())
                    return std::unexpected(std::string("nom d'interface vide dans --only"));
                const unsigned idx = if_nametoindex(ifname.c_str());
                if (!idx)
                    return std::unexpected(std::format("interface inconnue (--only) : {}", ifname));
                canary_ifindices.insert(idx);
            }
        }
        if (auto r = open(); !r)
            return std::unexpected(r.error());
        if (auto r = record_owned(); !r)
            return std::unexpected(r.error());
        const int active_fd = fd("lfw_active");
        if (active_fd < 0)
            return std::unexpected(std::string("map lfw_active absente de l'objet BPF (ABI incompatible ?)"));
        // S4: record whether an armed previous generation exists before deploy.
        // Because `lfw_active` is a BPF_MAP_TYPE_ARRAY, key 0 always exists
        // (initialized to 0), so we also verify that `lfw_chains[prev]` is
        // populated before treating `prev` as rollback-capable.
        const auto raw_prev = read_active(active_fd);
        std::optional<std::uint32_t> prev;
        if (raw_prev) {
            const int chains_outer = fd("lfw_chains");
            lfw_u32 existing_id = 0;
            const std::uint32_t p = *raw_prev;
            if (chains_outer >= 0 && bpf_map_lookup_elem(chains_outer, &p, &existing_id) == 0 && existing_id != 0)
                prev = p;
        }
        const std::uint32_t gen = 1 - raw_prev.value_or(0) % LFW_GEN_SLOTS;

        // 1. Maps internes neuves, dimensionnées au contenu (5.1).
        const auto& sz = img.sizes;
        auto chains = create(BPF_MAP_TYPE_HASH, "lfw_chains_i", sizeof(lfw_chain_key), sizeof(lfw_chain), sz.chains, 0);
        auto entries = create(BPF_MAP_TYPE_ARRAY, "lfw_entries_i", sizeof(lfw_u32), sizeof(lfw_entry), sz.entries, LFW_INNER_ARRAY_FLAGS);
        auto limits = create(BPF_MAP_TYPE_ARRAY, "lfw_limits_i", sizeof(lfw_u32), sizeof(lfw_limit), sz.limits, LFW_INNER_ARRAY_FLAGS);
        auto cidrs = create(BPF_MAP_TYPE_LPM_TRIE, "lfw_cidrs_i", sizeof(lfw_lpm_key), sizeof(lfw_u8), sz.cidrs, LFW_INNER_LPM_FLAGS);
        auto ports = create(BPF_MAP_TYPE_HASH, "lfw_ports_i", sizeof(lfw_portmap_key), sizeof(lfw_u64), sz.ports, 0);
        auto routes = create(BPF_MAP_TYPE_ARRAY, "lfw_routes_i", sizeof(lfw_u32), sizeof(lfw_route), sz.routes, LFW_INNER_ARRAY_FLAGS);
        auto route_lpm = create(BPF_MAP_TYPE_LPM_TRIE, "lfw_route_lpm_i", sizeof(lfw_route_lpm_key), sizeof(lfw_u32),
                                sz.route_lpm, LFW_INNER_LPM_FLAGS);
        for (const auto* m : {&chains, &entries, &limits, &cidrs, &ports, &routes, &route_lpm})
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

        std::vector<int> ingress, egress;
        for (const auto& c : img.chains) {
            lfw_chain_key key{0, c.hook == ir::Hook::Ingress ? LFW_INGRESS : LFW_EGRESS};
            if (!c.iface.empty()) {
                key.ifindex = if_nametoindex(c.iface.c_str());
                if (!key.ifindex)
                    return std::unexpected(std::format("interface inconnue : {}", c.iface));
            }
            // NAT masquerade (10.2) : adresse IPv4 courante de l'interface de
            // la chaîne, relue à chaque déploiement. Pas d'adresse = échec du
            // déploiement (jamais un SNAT vers 0.0.0.0 sur le fil).
            lfw_chain value = c.value;
            if (c.value.nat_kind == LFW_NAT_MASQUERADE) {
                if (key.ifindex == 0)
                    return std::unexpected(
                        "'masquerade' exige une interface de sortie — chaîne sans interface (10.2)");
                const auto v4 = interface_v4(key.ifindex);
                if (!v4)
                    return std::unexpected(std::format(
                        "'masquerade' : l'interface « {} » n'a pas d'adresse IPv4 (10.2)", c.iface));
                std::ranges::copy(*v4, value.nat_ip);
            }
            if (bpf_map_update_elem(chains->get(), &key, &value, BPF_NOEXIST))
                return fail("écriture des chaînes", errno);
            (c.hook == ir::Hook::Ingress ? ingress : egress).push_back(static_cast<int>(key.ifindex));
        }

        // `default drop|allow` (M3) : pseudo-chaînes sentinelle par hook — la
        // policy d'un (ifindex, hook) sans chaîne. Per-génération : un rollback
        // restaure les défauts de SA génération.
        if (img.has_hook_defaults()) {
            for (const lfw_u32 hook : {LFW_INGRESS, LFW_EGRESS}) {
                const lfw_u8 v = img.hook_defaults[hook];
                if (v == 0xFF)
                    continue;
                lfw_chain sent{};
                sent.policy_verdict = v;
                sent.policy_id = 0;  // compteur de stats dédié (sans bucket)
                sent.policy_flags = 0;
                const lfw_chain_key key{LFW_DEFAULT_IFINDEX, hook};
                if (bpf_map_update_elem(chains->get(), &key, &sent, BPF_ANY))
                    return fail("écriture du default", errno);
            }
        }
        for (std::uint32_t i = 0; i < img.routes.size(); ++i) {
            auto r = img.routes[i].value;
            if (!img.routes[i].in_iface.empty() && !(r.in_ifindex = if_nametoindex(img.routes[i].in_iface.c_str())))
                return std::unexpected(std::format("interface d'arrivée inconnue : {}", img.routes[i].in_iface));
            if (!(r.out_ifindex = if_nametoindex(img.routes[i].via.c_str())))
                return std::unexpected(std::format("interface de sortie inconnue : {}", img.routes[i].via));
            // Passerelle : MAC résolue dans la table de voisins AU CHARGEMENT
            // (3.11) ; échec = erreur (D13 apportera la re-résolution à chaud). 
            if (r.gw_family) {
                const auto mac = neighbor_mac(r.gw_family, r.gw, r.out_ifindex);
                if (!mac)
                    return std::unexpected(std::format(
                        "route {} : passerelle {} introuvable dans la table de voisins de « {} » (arp/nd) — "
                        "rendez-la joignable (ping) avant de charger",
                        img.routes[i].route_id, ip_text(r.gw_family, r.gw), img.routes[i].via));
                std::ranges::copy(*mac, r.gw_mac);
            }
            if (bpf_map_update_elem(routes->get(), &i, &r, BPF_ANY))
                return fail("écriture des routes", errno);
        }
        for (const auto& [k, ridx] : img.route_lpm)
            if (bpf_map_update_elem(route_lpm->get(), &k, &ridx, BPF_NOEXIST))
                return fail("écriture de lfw_route_lpm", errno);

        // 3. Insertion dans le slot inactif : les paquets en vol lisent encore
        //    l'autre slot, rien n'est visible avant la bascule.
        //    M10 + O8 + O51: clear slot `gen` (including route_meta and
        //    ct_timeouts) on ANY pre-swap failure after step 3 so switch_to(gen)
        //    can never arm a half-written or stale-metadata generation.
        const std::pair<const char*, const Fd*> families[] = {
            {"lfw_chains", &*chains}, {"lfw_entries", &*entries}, {"lfw_limits", &*limits},
            {"lfw_cidrs", &*cidrs},   {"lfw_ports", &*ports},     {"lfw_routes", &*routes},
            {"lfw_route_lpm", &*route_lpm},
        };
        const auto invalidate_slot = [&] {
            for (const auto& [name, _] : families) {
                if (const int outer = fd(name); outer >= 0)
                    (void)bpf_map_delete_elem(outer, &gen);
            }
            if (const int rm = fd("lfw_route_meta"); rm >= 0) {
                const lfw_route_meta zero_rm{};
                (void)bpf_map_update_elem(rm, &gen, &zero_rm, BPF_ANY);
            }
            if (const int ct = fd("lfw_ct_timeouts"); ct >= 0) {
                const lfw_ct_timeouts zero_ct{};
                (void)bpf_map_update_elem(ct, &gen, &zero_ct, BPF_ANY);
            }
        };
        for (const auto& [name, inner] : families) {
            const int outer = fd(name);
            const int inner_fd = inner->get();
            if (outer < 0 || bpf_map_update_elem(outer, &gen, &inner_fd, BPF_ANY)) {
                invalidate_slot();
                return fail(std::format("insertion dans {}[{}]", name, gen), outer < 0 ? ENOENT : errno);
            }
        }
        const int rmeta = fd("lfw_route_meta");
        if (rmeta < 0 || bpf_map_update_elem(rmeta, &gen, &img.route_meta, BPF_ANY)) {
            invalidate_slot();
            return fail(std::format("écriture de lfw_route_meta[{}]", gen), rmeta < 0 ? ENOENT : errno);
        }
        const int ctt = fd("lfw_ct_timeouts");
        if (ctt < 0 || bpf_map_update_elem(ctt, &gen, &img.ct_timeouts, BPF_ANY)) {
            invalidate_slot();
            return fail(std::format("écriture de lfw_ct_timeouts[{}]", gen), ctt < 0 ? ENOENT : errno);
        }

        // 4. Attachements AVANT la bascule (S4, audit) : le programme lisant
        //    lfw_active par paquet, attacher d'abord est sûr — tant que
        //    write_active n'a pas lieu, tout attachement fraîchement posé
        //    (ou remplacé) applique la génération EN COURS. La fenêtre
        //    fail-open « génération active, interfaces pas encore attachées »
        //    (une interface du périmètre d'un `default drop` restée sans
        //    programme serait autorisée par le noyau pendant les syscalls
        //    d'attach) disparaît : la bascule devient les DERNIERS
        //    écrits d'armement du déploiement. Retraits d'interfaces plus
        //    couvertes : après la bascule (étape 6) — jusqu'alors ces
        //    interfaces continuent de filtrer leur ancienne politique.
        std::set<unsigned> in_scope;
        if (img.has_hook_defaults())
            for (const auto& [i, name] : interfaces())
                if (name != "lo")
                    in_scope.insert(i);
        auto ingress_ifaces = covered(ingress);
        ingress_ifaces.insert(in_scope.begin(), in_scope.end());
        auto egress_ifaces = covered(egress);
        egress_ifaces.insert(ingress_ifaces.begin(), ingress_ifaces.end());
        egress_ifaces.insert(in_scope.begin(), in_scope.end());
        if (is_canary) {
            // M7.5 (SPEC 10.5): canary attaches XDP/TC ONLY on --only interfaces
            // (never touches or detaches production interfaces).
            std::erase_if(ingress_ifaces, [&](unsigned i) { return !canary_ifindices.contains(i); });
            std::erase_if(egress_ifaces, [&](unsigned i) { return !canary_ifindices.contains(i); });
        }
        if (debug_attach())
            std::fprintf(stderr, "lfwdebug : déploiement gén. %u%s : ingress=[%s] egress=[%s] périmètre=[%s]\n",
                         gen, is_canary ? " (canary)" : "", ifaces_text(ingress_ifaces).c_str(),
                         ifaces_text(egress_ifaces).c_str(), ifaces_text(in_scope).c_str());

        // État d'attachement PRÉ-déploiement : en cas d'échec, seuls les
        // attachements AJOUTÉS par ce déploiement sont défaits ; les
        // programmes remplacés (même binaire, génération active inchangée)
        // n'ont rien à restaurer.
        const auto pre_ingress = attached_ingress();
        const auto pre_egress = attached_egress();
        const auto restore_attaches = [&]() -> std::expected<void, std::string> {
            if (auto r = restore_ingress(pre_ingress, ingress_ifaces); !r)
                return r;
            return restore_egress(pre_egress, egress_ifaces);
        };

        if (auto r = attach_ingress_targets(ingress_ifaces); !r) {
            invalidate_slot();
            if (auto u = restore_attaches(); !u)
                return std::unexpected(std::format("{} ; restauration : {}", r.error(), u.error()));
            return std::unexpected(r.error());
        }
        // TC egress : interfaces filtrées en ingress (suivi des connexions
        // sortantes → réponses `established`), interfaces à chaîne egress et
        // périmètre du default-deny (un défaut non attaché n'est pas
        // opposable).
        if (auto r = attach_egress_targets(egress_ifaces); !r) {
            // L'egress n'est exigé que si la config en dépend (6.2) ;
            // sinon l'échec est toléré (implantation d'avant S4 conservée).
            if (!egress.empty() || img.needs_flows() || img.has_hook_defaults()) {
                invalidate_slot();
                const auto err = std::format(
                    "{} — requis par les chaînes egress, `default`, state / conns", r.error());
                if (auto u = restore_attaches(); !u)
                    return std::unexpected(std::format("{} ; restauration : {}", err, u.error()));
                return std::unexpected(err);
            }
            std::fprintf(stderr,
                         "lfwalld : avertissement : attachement egress impossible (%s) — "
                         "toléré, la configuration ne l'exige pas\n",
                         r.error().c_str());
        }

        // 5. Bascule atomique : bump_epoch PUIS write_active — les derniers
        //    écrits d'armement (S4). Une seule écriture arme la génération
        //    pour tous les paquets simultanément. L'époque (génération du
        //    cache de verdicts) est incrémentée avant : un paquet dans la
        //    fenêtre perd son cache périmé et ré-inspecte sous les règles
        //    encore actives.
        const int epoch_fd = fd("lfw_epoch");
        if (epoch_fd < 0) {
            invalidate_slot();
            const auto err = std::string("map lfw_epoch absente de l'objet BPF (ABI incompatible ?)");
            if (auto u = restore_attaches(); !u)
                return std::unexpected(std::format("{} ; restauration : {}", err, u.error()));
            return std::unexpected(err);
        }
        if (is_canary) {
            // M7.5 (SPEC 10.5): canary activation writes lfw_active_if[ifindex] = gen
            // without touching lfw_active, detaching prod ifaces, or purging dyn sets.
            const int active_if_fd = fd("lfw_active_if");
            if (active_if_fd < 0) {
                invalidate_slot();
                const auto err = std::string("map lfw_active_if absente de l'objet BPF (ABI incompatible ?)");
                if (auto u = restore_attaches(); !u)
                    return std::unexpected(std::format("{} ; restauration : {}", err, u.error()));
                return std::unexpected(err);
            }
            if (auto r = bump_epoch(epoch_fd); !r) {
                invalidate_slot();
                if (auto u = restore_attaches(); !u)
                    return std::unexpected(std::format("{} ; restauration : {}", r.error(), u.error()));
                return std::unexpected(r.error());
            }
            std::vector<lfw_u32> written_if;
            for (const unsigned ifidx : canary_ifindices) {
                const lfw_u32 k = static_cast<lfw_u32>(ifidx);
                if (bpf_map_update_elem(active_if_fd, &k, &gen, BPF_ANY)) {
                    const int err_no = errno;
                    for (const lfw_u32 prev_k : written_if)
                        (void)bpf_map_delete_elem(active_if_fd, &prev_k);
                    invalidate_slot();
                    const auto err = fail(std::format("écriture de lfw_active_if[{}]", k), err_no).error();
                    if (auto u = restore_attaches(); !u)
                        return std::unexpected(std::format("{} ; restauration : {}", err, u.error()));
                    return std::unexpected(err);
                }
                written_if.push_back(k);
            }
            return gen;
        }
        if (auto r = bump_epoch(epoch_fd); !r) {
            invalidate_slot();
            if (auto u = restore_attaches(); !u)
                return std::unexpected(std::format("{} ; restauration : {}", r.error(), u.error()));
            return std::unexpected(r.error());
        }
        if (auto r = write_active(active_fd, gen); !r) {
            invalidate_slot();
            if (auto u = restore_attaches(); !u)
                return std::unexpected(std::format("{} ; restauration : {}", r.error(), u.error()));
            return std::unexpected(r.error());
        }

        // 6. Retraits post-bascule (interfaces plus couvertes) : jusqu'ici
        //    ces interfaces continuaient de filtrer leur politique
        //    précédente ; entre bascule et retrait, le programme fraîchement
        //    replacé lit la NOUVELLE génération — chaîne absente ⇒ défaut du
        //    hook (drop en ingress) ou sentinelle `default` : jamais de
        //    fail-open. S4 : un échec ici (attaches posés, bascule faite) est
        //    un échec post-swap → rollback automatique switch_to(précédente).
        const auto post_swap_failure = [&](const std::string& err) -> std::unexpected<std::string> {
            std::string msg{err};
            if (prev) {
                if (auto r = switch_to(*prev); !r)
                    msg += std::format(" ; rollback automatique vers la génération {} IMPOSSIBLE : {}",
                                       *prev, r.error());
                else
                    msg += std::format(" ; rollback automatique vers la génération {} effectué", *prev);
            } else {
                // Premier déploiement : aucune génération précédente ; on
                // désarme la génération fraîchement basculée — write_active(0)
                // retombe sur la slot vide (chaînes absentes ⇒ decide() =
                // ACCEPT) : exactement l'état pré-déploiement, et le slow path
                // retrouve une cohérence (état : aucune révision active).
                if (auto r = write_active(active_fd, 0); !r)
                    msg += std::format(" ; DÉSARMEMENT impossible : {}", r.error());
                else
                    msg += " ; premier déploiement : génération désarmée (0)";
            }
            std::fprintf(stderr, "lfwalld : échec de déploiement après bascule : %s\n", msg.c_str());
            if (auto u = restore_attaches(); !u)
                msg += std::format(" ; restauration des attaches : {}", u.error());
            return std::unexpected(msg);
        };
        if (auto r = detach_uncovered_ingress(ingress_ifaces); !r)
            return post_swap_failure(r.error());
        if (auto r = detach_uncovered_egress(egress_ifaces); !r)
            return post_swap_failure(r.error());

        // O4: purge orphaned entries from pinned out-of-generation dynamic sets
        // whose set_id no longer exists in the deployed image.
        purge_orphan_dyn_sets(img.dynamic_ids);

        return gen;
    }

    std::expected<void, std::string> switch_to(std::uint32_t gen) override {
        if (gen >= LFW_GEN_SLOTS)
            return std::unexpected(std::format("génération {} invalide", gen));
        const Fd active(pinned("lfw_active"));
        if (active.get() < 0)
            return std::unexpected(std::string("aucune configuration chargée (maps épinglées absentes)"));
        // Le slot doit encore contenir une génération complète.
        for (const char* name :
             {"lfw_chains", "lfw_entries", "lfw_limits", "lfw_cidrs", "lfw_ports", "lfw_routes", "lfw_route_lpm"}) {
            const Fd outer(pinned(name));
            lfw_u32 id = 0;
            if (outer.get() < 0 || bpf_map_lookup_elem(outer.get(), &gen, &id) != 0)
                return std::unexpected(std::format("génération {} absente ({} vide)", gen, name));
        }
        // Un rollback est une nouvelle génération pour le cache de verdicts.
        const Fd epoch(pinned("lfw_epoch"));
        if (epoch.get() < 0)
            return std::unexpected(std::string("map lfw_epoch absente (maps épinglées incomplètes)"));
        if (auto r = bump_epoch(epoch.get()); !r)
            return r;
        return write_active(active.get(), gen);
    }

    std::expected<void, std::string> promote(std::uint32_t canary_gen, const compiler::MapImage& img) override {
        if (canary_gen >= LFW_GEN_SLOTS)
            return std::unexpected(std::format("génération canary {} invalide", canary_gen));
        if (auto r = open(); !r)
            return std::unexpected(r.error());
        if (auto r = record_owned(); !r)
            return std::unexpected(r.error());
        for (const char* name : gen_families) {
            const int outer = fd(name);
            lfw_u32 id = 0;
            if (outer < 0 || bpf_map_lookup_elem(outer, &canary_gen, &id) != 0)
                return std::unexpected(std::format("génération canary {} absente ({} vide)", canary_gen, name));
        }
        const int active_fd = fd("lfw_active");
        const int epoch_fd = fd("lfw_epoch");
        const int active_if_fd = fd("lfw_active_if");
        if (active_fd < 0 || epoch_fd < 0 || active_if_fd < 0)
            return std::unexpected(std::string("maps d'activation absentes de l'objet BPF (ABI incompatible ?)"));

        const auto targets = compute_targets(img, /*strict=*/true);
        if (!targets)
            return std::unexpected(targets.error());

        const auto pre_ingress = attached_ingress();
        const auto pre_egress = attached_egress();
        const auto restore_attaches = [&]() -> std::expected<void, std::string> {
            if (auto r = restore_ingress(pre_ingress, targets->ingress); !r)
                return r;
            return restore_egress(pre_egress, targets->egress);
        };

        if (auto r = attach_ingress_targets(targets->ingress); !r) {
            if (auto u = restore_attaches(); !u)
                return std::unexpected(std::format("{} ; restauration : {}", r.error(), u.error()));
            return std::unexpected(r.error());
        }
        if (auto r = attach_egress_targets(targets->egress); !r) {
            if (targets->has_egress_chain || img.needs_flows() || img.has_hook_defaults()) {
                const auto err = std::format(
                    "{} — requis par les chaînes egress, `default`, state / conns", r.error());
                if (auto u = restore_attaches(); !u)
                    return std::unexpected(std::format("{} ; restauration : {}", err, u.error()));
                return std::unexpected(err);
            }
            std::fprintf(stderr,
                         "lfwalld : avertissement : attachement egress impossible (%s) — "
                         "toléré, la configuration ne l'exige pas\n",
                         r.error().c_str());
        }
        if (auto r = bump_epoch(epoch_fd); !r) {
            if (auto u = restore_attaches(); !u)
                return std::unexpected(std::format("{} ; restauration : {}", r.error(), u.error()));
            return std::unexpected(r.error());
        }
        if (auto r = write_active(active_fd, canary_gen); !r) {
            if (auto u = restore_attaches(); !u)
                return std::unexpected(std::format("{} ; restauration : {}", r.error(), u.error()));
            return std::unexpected(r.error());
        }
        if (auto r = clear_active_if(active_if_fd); !r)
            return r;
        if (auto r = detach_uncovered_ingress(targets->ingress); !r)
            return r;
        if (auto r = detach_uncovered_egress(targets->egress); !r)
            return r;
        purge_orphan_dyn_sets(img.dynamic_ids);
        return {};
    }

    std::expected<void, std::string> abort_canary(std::uint32_t canary_gen,
                                                  const compiler::MapImage* prod_img) override {
        if (canary_gen >= LFW_GEN_SLOTS)
            return std::unexpected(std::format("génération canary {} invalide", canary_gen));
        const Fd epoch(pinned("lfw_epoch"));
        if (!epoch)
            return std::unexpected(std::string("map lfw_epoch absente (maps épinglées incomplètes)"));
        const Fd active_if(pinned("lfw_active_if"));
        if (!active_if)
            return std::unexpected(std::string("map lfw_active_if absente (maps épinglées incomplètes)"));
        if (auto r = bump_epoch(epoch.get()); !r)
            return r;
        if (auto r = clear_active_if(active_if.get()); !r)
            return r;
        for (const char* name : gen_families) {
            if (const Fd outer(pinned(name)); outer)
                (void)bpf_map_delete_elem(outer.get(), &canary_gen);
        }
        if (const Fd rm(pinned("lfw_route_meta")); rm) {
            const lfw_route_meta zero_rm{};
            (void)bpf_map_update_elem(rm.get(), &canary_gen, &zero_rm, BPF_ANY);
        }
        if (const Fd ct(pinned("lfw_ct_timeouts")); ct) {
            const lfw_ct_timeouts zero_ct{};
            (void)bpf_map_update_elem(ct.get(), &canary_gen, &zero_ct, BPF_ANY);
        }
        TargetIfaces prod_targets;
        if (prod_img) {
            if (auto t = compute_targets(*prod_img, /*strict=*/false))
                prod_targets = std::move(*t);
        }
        if (auto r = detach_uncovered_ingress(prod_targets.ingress); !r)
            return r;
        if (auto r = detach_uncovered_egress(prod_targets.egress); !r)
            return r;
        return {};
    }

    // Détache un prog XDP en respectant le mode de son attachement : le noyau
    // exige les bits de mode du programme installé (un détachement flags=0 sur
    // un prog générique échoue sans que l'échec soit visible — l'orphelin
    // continue de filtrer, cf. revue du 2026-11-10 / interface retirée). Le
    // mode courant est interrogé, les replis couvrent une course d'attachement,
    // et le résultat est vérifié.
    static std::expected<void, std::string> detach_xdp(unsigned int idx, std::string_view quoi) {
        LFW_OPTS(bpf_xdp_query_opts, q);
        __u32 mode = 0;
        if (bpf_xdp_query(static_cast<int>(idx), 0, &q) == 0) {
            if (q.attach_mode == XDP_ATTACHED_SKB)
                mode = XDP_FLAGS_SKB_MODE;
            else if (q.attach_mode == XDP_ATTACHED_DRV)
                mode = XDP_FLAGS_DRV_MODE;
            else if (q.attach_mode == XDP_ATTACHED_HW)
                mode = XDP_FLAGS_HW_MODE;
        }
        for (const __u32 f : {mode, XDP_FLAGS_SKB_MODE, XDP_FLAGS_DRV_MODE,
                              static_cast<__u32>(0)}) {
            if (bpf_xdp_detach(static_cast<int>(idx), f, nullptr) == 0) {
                __u32 reste = 0;
                if (bpf_xdp_query_id(static_cast<int>(idx), 0, &reste) || reste == 0)
                    return {};
            }
        }
        __u32 reste = 0;
        bpf_xdp_query_id(static_cast<int>(idx), 0, &reste); // juste pour le diagnostic
        return std::unexpected(std::format(
            "{} : prog XDP {} toujours attaché sur l'ifindex {} après détachement",
            quoi, reste, idx));
    }

    std::expected<void, std::string> unload(bool force) override {
        for (const auto& [idx, name] : interfaces()) {
            __u32 id = 0;
            if (bpf_xdp_query_id(idx, 0, &id) == 0 && id && (force || is_ours(id))) {
                if (auto r = detach_xdp(idx, "unload"); !r) return r;
            }
            if (const auto tc = classic_prog_id(idx); tc && (force || is_ours(*tc)))
                classic_detach(idx);
        }
        // Seconde passe stricte (fuite d'attachement, cf. revue du 2026-11-10),
        // AVEC garde S7 : seuls les ids de owned_prog_ids (nos programmes,
        // y compris ceux d'une instance précédente — les « orphelins » du
        // démon) sont détachés. Un prog étranger encore attaché (Cilium,
        // une autre instance non répertoriée…) est signalé et LAISSÉ EN
        // PLACE : détruire le filtre d'un tiers serait une atteinte à sa
        // disponibilité (constat S7 de l'audit). Les épingles du pin root
        // ne sont supprimées que si aucun id étranger n'a été rencontré.
        const auto owned = read_owned();
        std::vector<std::pair<std::string, __u32>> étrangers;
        for (const auto& [idx, name] : interfaces()) {
            __u32 id = 0;
            if (bpf_xdp_query_id(idx, 0, &id) != 0 || id == 0)
                continue; // interface disparue ou déjà propre
            if (!owned.contains(id)) {
                std::fprintf(stderr,
                             "lfwaud : unload : prog XDP étranger %u encore attaché sur %s (%u) : "
                             "laissé en place (S7) — `ip link set dev %s xdp off` s'il est vraiment à retirer\n",
                             id, name.c_str(), idx, name.c_str());
                étrangers.emplace_back(name, id);
                continue;
            }
            if (auto r = detach_xdp(idx, "unload, seconde passe"); !r)
                return r;
        }
        if (!étrangers.empty()) {
            std::string ids;
            for (const auto& [n, i] : étrangers)
                ids += std::format("{}@{} ", i, n);
            return std::unexpected(std::format(
                "unload interrompu : programmes étrangers laissés en place ({}), épingles {} conservées",
                ids, pin_root_.string()));
        }
        // Les liens TCX disparaissent avec leurs épingles (ci-dessous).
        std::error_code ec;
        fs::remove_all(pin_root_, ec);
        // Le fichier des ids n'est plus sous pin_root_ : suppression explicite.
        std::error_code rm;
        fs::remove(owned_path(), rm);
        if (ec)
            return std::unexpected(std::format("suppression de {} : {}", pin_root_.string(), ec.message()));
        return {};
    }

    std::vector<AttachStatus> status() const override {
        std::vector<AttachStatus> out;
        for (const auto& [idx, name] : interfaces()) {
            LFW_OPTS(bpf_xdp_query_opts, q);
            if (bpf_xdp_query(idx, 0, &q) != 0 || !q.prog_id || !is_ours(q.prog_id))
                continue;
            out.push_back({name, ir::Hook::Ingress,
                           q.attach_mode == XDP_ATTACHED_DRV ? "XDP native (drv)" : "XDP generic (skb)",
                           "non supporté"});
        }
        for (const auto& [idx, name] : interfaces())
            if (auto mode = egress_mode(idx))
                out.push_back({name, ir::Hook::Egress, std::move(*mode), "non supporté"});
        return out;
    }

    // M4.1 : somme les compteurs per-CPU de `lfw_stats` sur toutes les clés,
    // plus `lfw_ring_drops`. Les maps percpu renvoient un tableau indexé par
    // CPU (valeur arrondie à 8 o × libbpf_num_possible_cpus()).
    std::expected<StatsSnapshot, std::string> read_stats() const override {
        // même layout que `struct counter` de lfwall.bpf.c
        struct stat_counter {
            std::uint64_t packets, bytes;
        };
        const Fd stats(pinned("lfw_stats"));
        if (!stats)
            return std::unexpected(std::string("map lfw_stats absente (aucune configuration déployée ?)"));
        const Fd drops(pinned("lfw_ring_drops"));
        if (!drops)
            return std::unexpected(std::string("map lfw_ring_drops absente (aucune configuration déployée ?)"));

        const long ncpu = libbpf_num_possible_cpus();
        if (ncpu <= 0)
            return std::unexpected(std::string("libbpf_num_possible_cpus a échoué"));
        constexpr std::size_t vstride = (sizeof(stat_counter) + 7) / 8 * 8; // arrondi noyau des per-CPU
        std::vector<std::uint8_t> per_cpu(vstride * static_cast<std::size_t>(ncpu));

        StatsSnapshot snap;
        std::uint32_t key = 0, next = 0;
        bool have = false;
        while (bpf_map_get_next_key(stats.get(), have ? &key : nullptr, &next) == 0) {
            key = next;
            have = true;
            if (bpf_map_lookup_elem(stats.get(), &key, per_cpu.data()) != 0)
                continue;
            StatCounter c{.id = key};
            // Vues bornées sur les valeurs par CPU (vstride × ncpu octets).
            const std::span<const std::uint8_t> per_cpu_view{per_cpu};
            for (long i = 0; i < ncpu; ++i) {
                stat_counter v{};
                const auto bytes = per_cpu_view.subspan(vstride * static_cast<std::size_t>(i), sizeof v);
                std::copy(bytes.begin(), bytes.end(), reinterpret_cast<std::uint8_t*>(&v));
                c.packets += v.packets;
                c.bytes += v.bytes;
            }
            snap.counters.push_back(c);
        }

        const std::uint32_t zero = 0;
        constexpr std::size_t dstride = 8; // lfw_ring_drops : valeur __u64
        std::vector<std::uint8_t> drops_cpu(dstride * static_cast<std::size_t>(ncpu));
        if (bpf_map_lookup_elem(drops.get(), &zero, drops_cpu.data()) == 0) {
            const std::span<const std::uint8_t> drops_view{drops_cpu};
            for (long i = 0; i < ncpu; ++i) {
                std::uint64_t v = 0;
                const auto bytes = drops_view.subspan(dstride * static_cast<std::size_t>(i), dstride);
                std::copy(bytes.begin(), bytes.end(), reinterpret_cast<std::uint8_t*>(&v));
                snap.ring_drops += v;
            }
        }

        std::ranges::sort(snap.counters, {}, &StatCounter::id);
        return snap;
    }

    std::expected<std::vector<FlowEntry>, std::string> read_flows() const override {
        const Fd flows(pinned("lfw_flows"));
        if (!flows)
            return std::unexpected(std::string("map lfw_flows absent (no configuration deployed?)"));

        lfw_ct_timeouts ct_t{};
        if (const Fd active(pinned("lfw_active")); active) {
            const lfw_u32 zero = 0;
            lfw_u32 gen = 0;
            if (bpf_map_lookup_elem(active.get(), &zero, &gen) == 0) {
                if (const Fd ctt(pinned("lfw_ct_timeouts")); ctt)
                    (void)bpf_map_lookup_elem(ctt.get(), &gen, &ct_t);
            }
        }

        timespec ts{};
        ::clock_gettime(CLOCK_MONOTONIC, &ts);
        const std::uint64_t now_ns =
            static_cast<std::uint64_t>(ts.tv_sec) * 1'000'000'000ull + static_cast<std::uint64_t>(ts.tv_nsec);

        const auto eff_timeout_ns = [&](const lfw_flow& f, std::uint8_t proto) noexcept -> std::uint64_t {
            if (f.timeout_s)
                return static_cast<std::uint64_t>(f.timeout_s) * 1'000'000'000ull;
            if (f.closing)
                return ct_t.tcp_closing_ns ? ct_t.tcp_closing_ns : LFW_CT_CLOSING_NS;
            if (proto == IPPROTO_TCP) {
                if (f.replied)
                    return ct_t.tcp_established_ns ? ct_t.tcp_established_ns : LFW_CT_TCP_ESTABLISHED_NS;
                return ct_t.tcp_new_ns ? ct_t.tcp_new_ns : LFW_CT_OTHER_NS;
            }
            if (proto == IPPROTO_UDP)
                return ct_t.udp_ns ? ct_t.udp_ns : LFW_CT_OTHER_NS;
            if (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6)
                return ct_t.icmp_ns ? ct_t.icmp_ns : LFW_CT_OTHER_NS;
            return ct_t.other_ns ? ct_t.other_ns : LFW_CT_OTHER_NS;
        };

        std::vector<FlowEntry> out;
        lfw_flow_key key{}, next{};
        bool have = false;
        while (bpf_map_get_next_key(flows.get(), have ? &key : nullptr, &next) == 0) {
            key = next;
            have = true;
            lfw_flow f{};
            if (bpf_map_lookup_elem(flows.get(), &key, &f) != 0)
                continue;
            const std::uint64_t t_ns = eff_timeout_ns(f, key.proto);
            const std::uint64_t age_ns = now_ns > f.last_ns ? (now_ns - f.last_ns) : 0;
            if (age_ns > t_ns)
                continue; // expired (not yet lazily purged by dataplane)
            const std::uint64_t rem_ns = t_ns - age_ns;

            FlowEntry e;
            e.family = key.family;
            e.proto = key.proto;
            const bool a_orig = f.orig_is_a != 0;
            e.src = ip_text(key.family, a_orig ? std::span<const std::uint8_t>{key.src}
                                               : std::span<const std::uint8_t>{key.dst});
            e.sport = a_orig ? key.sport : key.dport;
            e.dst = ip_text(key.family, a_orig ? std::span<const std::uint8_t>{key.dst}
                                               : std::span<const std::uint8_t>{key.src});
            e.dport = a_orig ? key.dport : key.sport;
            e.state = f.closing ? "closing" : (f.replied ? "established" : "new");
            e.ttl_s = (rem_ns + 999'999'999ull) / 1'000'000'000ull;
            e.timeout_s = t_ns / 1'000'000'000ull;
            if (f.nat) {
                e.nat = true;
                e.nat_src = ip_text(key.family, f.nat_src);
                e.nat_sport = f.nat_sport;
            }
            out.push_back(std::move(e));
        }

        std::ranges::sort(out, {}, [](const FlowEntry& e) {
            return std::tie(e.proto, e.src, e.sport, e.dst, e.dport);
        });
        return out;
    }

    std::expected<void, std::string> set_add(std::uint32_t id, ir::SetKind kind, std::string_view elem,
                                             std::optional<std::chrono::seconds> timeout) override {
        return dyn_set_op(pin_root_, id, kind, elem, true, timeout);
    }

    std::expected<void, std::string> set_remove(std::uint32_t id, ir::SetKind kind, std::string_view elem) override {
        return dyn_set_op(pin_root_, id, kind, elem, false, std::nullopt);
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
            // Sous-vue bornée sur le champ set_id de la clé (id_offset + 4 ≤ ksize).
            const std::span<const std::uint8_t> next_view{next};
            const auto id_bytes = next_view.subspan(id_offset, sizeof set);
            std::copy(id_bytes.begin(), id_bytes.end(), reinterpret_cast<std::uint8_t*>(&set));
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
        if (!ec) {
            fs::permissions(pin_root_, fs::perms::owner_all, fs::perm_options::replace, ec);
            fs::permissions(pin_dir_, fs::perms::owner_all, fs::perm_options::replace, ec);
        }
        // libbpf référence le tampon : `elf_` vit autant que `obj_`.
        LFW_OPTS(bpf_object_open_opts, opts, .object_name = "lfwall", .kernel_log_level = 1);
        obj_ = bpf_object__open_mem(elf_.data(), elf_.size(), &opts);
        if (!obj_)
            return fail("ouverture de l'objet BPF (mémoire)", errno);
        bpf_map* map = nullptr;
        bpf_object__for_each_map(map, obj_) {
            const auto* name = bpf_map__name(map);
            if (name && name[0] == '.') // .rodata/.bss : internes à libbpf
                continue;
            const auto path = pin_dir_ / name;
            bpf_map__set_pin_path(map, path.c_str());
        }
        // libbpf attache en TCX avec le type d'attache attendu du programme :
        // `SEC("tc")` laisse 0 et le noyau refuse le lien (EINVAL). Le filtre
        // clsact de repli ignore ce champ.
        if (auto* tc = bpf_object__find_program_by_name(obj_, std::string(tc_prog).c_str()))
            bpf_program__set_expected_attach_type(tc, BPF_TCX_EGRESS);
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

    // Époque monotone du cache de verdicts : lue puis réécrite +1 (clé 0).
    // Seul le chargeur écrit (appels sérialisés), pas de course lecture/écriture.
    static std::expected<void, std::string> bump_epoch(int epoch_fd) {
        const std::uint32_t zero = 0;
        std::uint32_t epoch = 0;
        if (bpf_map_lookup_elem(epoch_fd, &zero, &epoch))
            return fail("lecture de l'époque", errno);
        ++epoch;
        if (bpf_map_update_elem(epoch_fd, &zero, &epoch, BPF_ANY))
            return fail("écriture de l'époque", errno);
        return {};
    }

    static constexpr std::array<const char*, 7> gen_families = {
        "lfw_chains", "lfw_entries", "lfw_limits", "lfw_cidrs", "lfw_ports", "lfw_routes", "lfw_route_lpm",
    };

    struct TargetIfaces {
        std::set<unsigned> ingress;
        std::set<unsigned> egress;
        bool has_egress_chain = false;
    };

    static std::expected<TargetIfaces, std::string> compute_targets(const compiler::MapImage& img, bool strict) {
        std::vector<int> in_idx, eg_idx;
        for (const auto& c : img.chains) {
            unsigned ifidx = 0;
            if (!c.iface.empty()) {
                ifidx = if_nametoindex(c.iface.c_str());
                if (!ifidx) {
                    if (strict)
                        return std::unexpected(std::format("interface inconnue : {}", c.iface));
                    continue;
                }
            }
            (c.hook == ir::Hook::Ingress ? in_idx : eg_idx).push_back(static_cast<int>(ifidx));
        }
        std::set<unsigned> in_scope;
        if (img.has_hook_defaults())
            for (const auto& [i, name] : interfaces())
                if (name != "lo")
                    in_scope.insert(i);
        TargetIfaces t;
        t.has_egress_chain = !eg_idx.empty();
        t.ingress = covered(in_idx);
        t.ingress.insert(in_scope.begin(), in_scope.end());
        t.egress = covered(eg_idx);
        t.egress.insert(t.ingress.begin(), t.ingress.end());
        t.egress.insert(in_scope.begin(), in_scope.end());
        return t;
    }

    static std::expected<void, std::string> clear_active_if(int active_if_fd) {
        std::vector<lfw_u32> keys;
        lfw_u32 key = 0, next = 0;
        bool have = false;
        while (bpf_map_get_next_key(active_if_fd, have ? &key : nullptr, &next) == 0) {
            keys.push_back(next);
            key = next;
            have = true;
        }
        for (const lfw_u32 k : keys) {
            if (bpf_map_delete_elem(active_if_fd, &k) != 0 && errno != ENOENT)
                return fail(std::format("suppression de lfw_active_if[{}]", k), errno);
        }
        return {};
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
        LFW_OPTS(bpf_map_create_opts, opts, .map_flags = flags);
        Fd f(bpf_map_create(type, name, key_size, value_size, max_entries, &opts));
        if (f.get() < 0)
            return fail(std::format("création de la map {} ({} entrées)", name, max_entries), errno);
        return f;
    }

    // Interfaces couvertes par des chaînes d'un hook (D17) : ifindex 0 (chaîne
    // sans `on`) = toutes les interfaces présentes, sauf lo.
    static std::set<unsigned> covered(const std::vector<int>& idx) {
        std::set<unsigned> out;
        for (const int i : idx)
            if (i > 0)
                out.insert(static_cast<unsigned>(i));
        if (std::ranges::contains(idx, 0))
            for (const auto& [i, name] : interfaces())
                if (name != "lo")
                    out.insert(i);
        return out;
    }

    std::expected<int, std::string> prog_fd(std::string_view name) const {
        const auto* prog = bpf_object__find_program_by_name(obj_, std::string(name).c_str());
        if (!prog)
            return std::unexpected(std::format("programme {} absent de l'objet BPF", name));
        return bpf_program__fd(prog);
    }

    // --- Attachements (S4 : décomposés attach / retrait / capture / restaure)

    // Injection d'échec S4, pour les tests fonctionnels exclusivement (le
    // démon de production n'a jamais cette variable dans son environnement,
    // et un acteur local n'en contrôle pas l'environnement d'un démon root) :
    // LFWALL_TEST_FAIL_ATTACH=ingress|egress fait échouer l'attachement du
    // hook nommé avant toute modification ; =post_swap fait échouer la passe
    // de retrait post-bascule, seulement si elle a effectivement du travail
    // (sinon un premier déploiement échouerait systématiquement).
    static std::optional<std::string> test_fail_inject(const std::string_view hook,
                                                       const bool has_work) {
        const char* v = std::getenv("LFWALL_TEST_FAIL_ATTACH");
        if (!v || std::string_view(v) != hook || !has_work)
            return std::nullopt;
        return std::optional(std::format(
            "échec d'attachement {} injecté (LFWALL_TEST_FAIL_ATTACH, test S4)", hook));
    }

    // Attache le programme XDP aux interfaces cibles du déploiement (D17). S4 :
    // appelé AVANT la bascule — voir deploy(), étape 4. Aucun retrait ici : la
    // passe de retrait des interfaces plus couvertes est postérieure à la
    // bascule (detach_uncovered_ingress).
    std::expected<void, std::string> attach_ingress_targets(const std::set<unsigned>& targets) {
        if (targets.empty())
            return {};
        if (const auto inject = test_fail_inject("ingress", true))
            return std::unexpected(*inject);
        const auto pfd = prog_fd(xdp_prog);
        if (!pfd)
            return std::unexpected(pfd.error());
        // LFWALL_XDP_MODE=skb|drv force un mode (défaut : drv d'abord, repli skb).
        // Sur veth, le XDP natif ne peut PAS réémettre vers soi-même (XDP_TX /
        // redirect vers l'ifindex d'arrivée échouent, -ENXIO, le pair doit avoir
        // un programme XDP) : la réponse forgée de `reject` (10.1) y serait
        // silencieusement droppée. On préfère donc le mode générique (skb) sur
        // veth, où generic_xdp_tx/redirect fonctionnent.
        const char* forced = std::getenv("LFWALL_XDP_MODE");
        const bool want_skb = forced && std::string_view(forced) == "skb";
        const bool want_drv = forced && std::string_view(forced) == "drv";
        for (const unsigned i : targets) {
            char name[IFNAMSIZ] = {};
            const bool veth = if_indextoname(i, name) && is_veth_driver(name);
            const bool skb_first = want_skb || (veth && !want_drv);
            bool ok = false;
            const char* mode = "skb";
            if (skb_first)
                ok = bpf_xdp_attach(static_cast<int>(i), *pfd, XDP_FLAGS_SKB_MODE, nullptr) == 0 ||
                     (mode = "drv", bpf_xdp_attach(static_cast<int>(i), *pfd, XDP_FLAGS_DRV_MODE, nullptr) == 0);
            else
                ok = bpf_xdp_attach(static_cast<int>(i), *pfd, XDP_FLAGS_DRV_MODE, nullptr) == 0 ||
                     (mode = "skb", bpf_xdp_attach(static_cast<int>(i), *pfd, XDP_FLAGS_SKB_MODE, nullptr) == 0);
            if (debug_attach())
                std::println(stderr, "lfwdebug : XDP sur {}({}) mode={}{}", name, i, mode, ok ? "" : " ÉCHEC");
            if (!ok)
                return fail(std::format("attachement XDP ingress (mode {}) sur ifindex {}", mode, i), errno);
        }
        return {};
    }

    // Retrait des interfaces couvertes par la génération précédente mais plus
    // par celle déployée (D17) — passe post-bascule : voir deploy(), étape 6.
    std::expected<void, std::string> detach_uncovered_ingress(const std::set<unsigned>& targets) {
        std::vector<std::pair<unsigned, std::string>> a_retirer;
        for (const auto& [i, name] : interfaces()) {
            __u32 id = 0;
            if (!targets.contains(i) && bpf_xdp_query_id(static_cast<int>(i), 0, &id) == 0 && id
                && is_ours(id))
                a_retirer.emplace_back(i, name);
        }
        if (const auto inject = test_fail_inject("post_swap", !a_retirer.empty()))
            return std::unexpected(*inject);
        for (const auto& [i, name] : a_retirer) {
            if (debug_attach())
                std::fprintf(stderr, "lfwdebug : XDP retiré de %s(%u) (plus couvert)\n", name.c_str(), i);
            if (auto r = detach_xdp(i, std::format("retrait de {} (plus couvert)", name)); !r)
                return r;
        }
        return {};
    }

    // --- Egress -----------------------------------------------------------------
    //
    // TCX (noyau ≥ 6.6, intégré : ni qdisc ni module) en priorité : chaque
    // attachement est un bpf_link épinglé dans notre bpffs — propriété sans
    // ambiguïté, remplacement atomique du programme au reload, et `unload`
    // détache tout en supprimant les épingles. Repli sur le filtre classique
    // clsact (module sch_ingress) pour les noyaux plus anciens.

    static constexpr __u32 tc_handle = 0x1f;  // clsact : handle/priorité fixes,
    static constexpr __u32 tc_priority = 1;   // remplacés en place, jamais empilés

    [[nodiscard]] fs::path tcx_pin(unsigned ifindex) const { return pin_dir_ / std::format("tcx_egress_{}", ifindex); }

    static std::optional<__u32> classic_prog_id(unsigned ifindex) {
        LFW_OPTS(bpf_tc_hook, hook, .ifindex = static_cast<int>(ifindex), .attach_point = BPF_TC_EGRESS);
        LFW_OPTS(bpf_tc_opts, opts, .handle = tc_handle, .priority = tc_priority);
        if (bpf_tc_query(&hook, &opts) != 0 || !opts.prog_id)
            return std::nullopt;
        return opts.prog_id;
    }

    static void classic_detach(unsigned ifindex) {
        LFW_OPTS(bpf_tc_hook, hook, .ifindex = static_cast<int>(ifindex), .attach_point = BPF_TC_EGRESS);
        LFW_OPTS(bpf_tc_opts, opts, .handle = tc_handle, .priority = tc_priority);
        bpf_tc_detach(&hook, &opts); // le qdisc clsact reste : d'autres filtres peuvent y vivre
    }

    static std::expected<void, std::string> classic_attach(unsigned ifindex, int pfd) {
        LFW_OPTS(bpf_tc_hook, hook, .ifindex = static_cast<int>(ifindex), .attach_point = BPF_TC_EGRESS);
        if (const int rc = bpf_tc_hook_create(&hook); rc != 0 && rc != -EEXIST)
            return fail(std::format("création du qdisc clsact sur ifindex {}", ifindex), rc);
        LFW_OPTS(bpf_tc_opts, opts, .prog_fd = pfd, .flags = BPF_TC_F_REPLACE, .handle = tc_handle,
                    .priority = tc_priority);
        if (const int rc = bpf_tc_attach(&hook, &opts); rc != 0)
            return fail(std::format("attachement TC egress sur ifindex {}", ifindex), rc);
        return {};
    }

    // Programme lfwall attaché en egress (TCX ou clsact) : mode, ou nullopt.
    std::optional<std::string> egress_mode(unsigned ifindex) const {
        __u32 ids[16]{};
        LFW_OPTS(bpf_prog_query_opts, q, .prog_ids = ids, .count = 16);
        if (bpf_prog_query_opts(static_cast<int>(ifindex), BPF_TCX_EGRESS, &q) == 0) {
            // Vue bornée sur les ids rendus (q.count ≤ 16).
            const std::span<const __u32> prog_ids{ids};
            for (__u32 k = 0; k < q.count && k < 16; ++k)
                if (is_ours(prog_ids[k]))
                    return "TCX";
        }
        if (const auto id = classic_prog_id(ifindex); id && is_ours(*id))
            return "TC (clsact)";
        return std::nullopt;
    }

    // Cas fréquent d'échec du repli clsact : noyau mis à jour sans redémarrage,
    // les modules du noyau en cours (dont sch_ingress) ne sont plus sur disque.
    static std::string modules_hint() {
        utsname u{};
        if (::uname(&u) != 0)
            return {};
        std::error_code ec;
        if (fs::exists(fs::path("/lib/modules") / u.release, ec))
            return {};
        return std::format(
            "\n  → les modules du noyau en cours ({}) sont absents de /lib/modules : noyau mis à jour sans "
            "redémarrage ? Redémarrez ; un noyau ≥ 6.6 (TCX intégré) n'a besoin d'aucun module.",
            u.release);
    }

    std::expected<void, std::string> tcx_attach(unsigned ifindex, bpf_program* prog) {
        const auto pin = tcx_pin(ifindex);
        // Lien existant (déploiement précédent) : échange atomique du programme.
        // L'existence de l'épingle est testée d'abord : sans elle, libbpf
        // journaliserait un échec d'ouverture à chaque premier déploiement.
        std::error_code ec;
        if (bpf_link* link = fs::exists(pin, ec) ? bpf_link__open(pin.c_str()) : nullptr) {
            const int rc = bpf_link__update_program(link, prog);
            const int lfd = bpf_link__fd(link);
            bpf_link__disconnect(link); // l'épingle garde le lien vivant
            bpf_link__destroy(link);    // lien déconnecté : ne ferme pas le fd
            ::close(lfd);               // fermer le fd d'un lien épinglé ne le détache pas
            if (rc == 0)
                return {};
            ::unlink(pin.c_str()); // lien mort (interface recréée…) : on repart de zéro
        }
        bpf_link* link = bpf_program__attach_tcx(prog, static_cast<int>(ifindex), nullptr);
        if (!link)
            return fail(std::format("attachement TCX egress sur ifindex {}", ifindex), errno);
        const int rc = bpf_link__pin(link, pin.c_str());
        const int lfd = bpf_link__fd(link);
        bpf_link__disconnect(link);
        bpf_link__destroy(link); // lien déconnecté : ne ferme pas le fd
        ::close(lfd);            // l'épingle seule garde le lien vivant ; fermer le fd ne détache pas un lien épinglé
        if (rc != 0)
            return fail(std::format("épinglage du lien TCX sur ifindex {}", ifindex), rc);
        return {};
    }

    std::expected<void, std::string> attach_egress_targets(const std::set<unsigned>& targets) {
        if (targets.empty())
            return {};
        if (const auto inject = test_fail_inject("egress", true))
            return std::unexpected(*inject);
        auto* prog = bpf_object__find_program_by_name(obj_, std::string(tc_prog).c_str());
        if (!prog)
            return std::unexpected(std::format("programme {} absent de l'objet BPF", tc_prog));
        for (const unsigned i : targets) {
            if (auto r = tcx_attach(i, prog); !r) {
                // TCX indisponible (noyau < 6.6) : filtre classique.
                if (auto c = classic_attach(i, bpf_program__fd(prog)); !c)
                    return std::unexpected(std::format("{} ; repli clsact : {}{}", r.error(), c.error(), modules_hint()));
            }
        }
        return {};
    }

    // Retraits egress post-bascule (interfaces plus couvertes) : voir
    // deploy(), étape 6.
    std::expected<void, std::string> detach_uncovered_egress(const std::set<unsigned>& targets) {
        std::vector<std::pair<unsigned, std::string>> pins_links, filtres;
        for (const auto& [i, name] : interfaces()) {
            if (targets.contains(i))
                continue;
            std::error_code ec;
            if (fs::exists(tcx_pin(i), ec) && !ec)
                pins_links.emplace_back(i, name);
            if (const auto id = classic_prog_id(i); id && is_ours(*id))
                filtres.emplace_back(i, name);
        }
        if (const auto inject = test_fail_inject("post_swap", !pins_links.empty() || !filtres.empty()))
            return std::unexpected(*inject);
        for (const auto& [i, name] : pins_links)
            ::unlink(tcx_pin(i).c_str());
        for (const auto& [i, name] : filtres)
            classic_detach(i);
        return {};
    }

    // --- S4 : capture et restauration de l'état d'attachement ------------------
    //
    // Un déploiement qui échoue doit laisser les attaches EXACTEMENT comme il
    // les a trouvées. Seuls les attachements AJOUTÉS par ce déploiement sont
    // défaits : les programmes remplacés (même binaire, générations lues par
    // lfw_active) n'ont rien à restaurer. Best-effort : le message d'erreur du
    // déploiement hérite de tout échec de restauration.

    // Interfaces portant déjà UN PROGRAMME À NOUS en ingress (XDP).
    std::set<unsigned> attached_ingress() const {
        std::set<unsigned> out;
        for (const auto& [idx, name] : interfaces()) {
            __u32 id = 0;
            if (bpf_xdp_query_id(static_cast<int>(idx), 0, &id) == 0 && id && is_ours(id))
                out.insert(idx);
        }
        return out;
    }

    // Interfaces portant déjà UN PROGRAMME À NOUS en egress (TCX épinglé ou
    // filtre clsact classique).
    std::set<unsigned> attached_egress() const {
        std::set<unsigned> out;
        for (const auto& [idx, name] : interfaces())
            if (egress_mode(idx))
                out.insert(idx);
        return out;
    }

    std::expected<void, std::string> restore_ingress(const std::set<unsigned>& pre,
                                                     const std::set<unsigned>& deployed) {
        std::expected<void, std::string> err;
        for (const unsigned i : deployed) {
            if (pre.contains(i))
                continue;
            if (auto r = detach_xdp(i, "restauration d'un déploiement échoué (attachement XDP ingress ajouté)"); !r && !err)
                err = r;
        }
        return err;
    }

    std::expected<void, std::string> restore_egress(const std::set<unsigned>& pre,
                                                    const std::set<unsigned>& deployed) {
        for (const unsigned i : deployed) {
            if (pre.contains(i))
                continue;
            // Lien TCX fraîchement épinglé : désépingler suffit (le bpf_link
            // n'a plus aucun fd référent : il est détruit, donc détaché).
            std::error_code ec;
            if (fs::exists(tcx_pin(i), ec) && !ec)
                ::unlink(tcx_pin(i).c_str());
            // Filtre clsact classique posé par CE déploiement : retiré.
            if (const auto id = classic_prog_id(i); id && is_ours(*id))
                classic_detach(i);
        }
        return {};
    }

    static std::vector<std::pair<unsigned, std::string>> interfaces() {
        std::vector<std::pair<unsigned, std::string>> out;
        if (auto* list = if_nameindex()) {
            // Liste rendue par le noyau, terminée par if_index == 0 : parcours
            // par pointeur imposé par l'API (pas de longueur fournie).
#pragma clang unsafe_buffer_usage begin
            for (auto* p = list; p->if_index; ++p)
                out.emplace_back(p->if_index, p->if_name);
#pragma clang unsafe_buffer_usage end
            if_freenameindex(list);
        }
        return out;
    }

    // --- Propriété des programmes ----------------------------------------------
    //
    // BPF_PROG_GET_FD_BY_ID exige CAP_SYS_ADMIN (pas CAP_BPF) : on ne peut pas
    // identifier nos programmes par leur nom une fois les capacités réduites.
    // On enregistre donc les ids de NOS programmes au déploiement (lecture
    // d'infos sur un fd que l'on possède déjà : aucune capacité requise) dans
    // `owned_prog_ids` (un u32 par ligne, texte), et `is_ours` est un simple
    // test d'appartenance.

    [[nodiscard]] fs::path owned_path() const { return meta_dir_ / std::format("owned_prog_ids.v{}", LFW_ABI_VERSION); }

    // Fichier absent ou illisible : rien d'enregistré, donc rien n'est à nous.
    [[nodiscard]] std::set<__u32> read_owned() const {
        std::set<__u32> out;
        std::ifstream in(owned_path());
        for (unsigned long long v; in >> v;)
            out.insert(static_cast<__u32>(v));
        return out;
    }

    // Ids actuellement attachés (XDP, TCX, clsact) : requêtes netlink/bpf
    // d'interface, CAP_NET_ADMIN seul. Inclut les programmes d'autrui ; ne sert
    // qu'à filtrer des ids déjà enregistrés.
    static std::set<__u32> attached_ids() {
        std::set<__u32> out;
        for (const auto& [idx, name] : interfaces()) {
            __u32 id = 0;
            if (bpf_xdp_query_id(static_cast<int>(idx), 0, &id) == 0 && id)
                out.insert(id);
            __u32 ids[16]{};
            LFW_OPTS(bpf_prog_query_opts, q, .prog_ids = ids, .count = 16);
            if (bpf_prog_query_opts(static_cast<int>(idx), BPF_TCX_EGRESS, &q) == 0) {
                // Vue bornée sur les ids rendus (q.count ≤ 16).
                const std::span<const __u32> prog_ids{ids};
                for (__u32 k = 0; k < q.count && k < 16; ++k)
                    out.insert(prog_ids[k]);
            }
            if (const auto tc = classic_prog_id(idx))
                out.insert(*tc);
        }
        return out;
    }

    // Enregistre les ids de nos programmes fraîchement chargés, fusionnés avec
    // les ids déjà connus mais encore attachés (anciens programmes à détacher) ;
    // les autres sont élagués pour borner la taille du fichier.
    std::expected<void, std::string> record_owned() const {
        std::set<__u32> keep;
        for (const auto name : {xdp_prog, tc_prog}) {
            const auto* prog = bpf_object__find_program_by_name(obj_, std::string(name).c_str());
            if (!prog)
                continue;
            bpf_prog_info info{};
            __u32 len = sizeof info;
            if (bpf_prog_get_info_by_fd(bpf_program__fd(prog), &info, &len) == 0 && info.id)
                keep.insert(info.id);
        }
        const auto attached = attached_ids();
        for (const __u32 id : read_owned())
            if (attached.contains(id))
                keep.insert(id);
        // Le répertoire d'état existe normalement déjà ; par sécurité on le crée.
        std::error_code mk;
        fs::create_directories(meta_dir_, mk);
        // Écriture atomique : un lecteur ne voit jamais un fichier tronqué.
        const auto tmp = fs::path(owned_path().string() + ".tmp");
        {
            std::ofstream out(tmp, std::ios::trunc);
            for (const __u32 id : keep)
                out << id << '\n';
            if (!out.flush())
                return std::unexpected(std::format("écriture de {}", tmp.string()));
        }
        std::error_code ec;
        fs::rename(tmp, owned_path(), ec);
        if (ec)
            return std::unexpected(std::format("enregistrement de {} : {}", owned_path().string(), ec.message()));
        return {};
    }

    bool is_ours(__u32 prog_id) const { return read_owned().contains(prog_id); }

    void purge_orphan_dyn_sets(const std::map<std::string, std::uint32_t>& dynamic_ids) const {
        std::set<lfw_u32> keep;
        for (const auto& [_, id] : dynamic_ids)
            keep.insert(id);
        for (const ir::SetKind kind : {ir::SetKind::Cidr, ir::SetKind::Port}) {
            const Fd m = dyn_map(kind);
            if (!m)
                continue;
            const std::size_t ksize = kind == ir::SetKind::Cidr ? sizeof(lfw_lpm_key) : sizeof(lfw_port_key);
            const std::size_t id_off =
                kind == ir::SetKind::Cidr ? offsetof(lfw_lpm_key, set_id) : offsetof(lfw_port_key, set_id);
            std::vector<std::vector<std::uint8_t>> victims;
            std::vector<std::uint8_t> key(ksize), next(ksize);
            void* cur = nullptr;
            while (bpf_map_get_next_key(m.get(), cur, next.data()) == 0) {
                lfw_u32 set_id = 0;
                const auto id_bytes = std::span<const std::uint8_t>{next}.subspan(id_off, sizeof set_id);
                std::copy(id_bytes.begin(), id_bytes.end(), reinterpret_cast<std::uint8_t*>(&set_id));
                if (kind == ir::SetKind::Cidr)
                    set_id = std::byteswap(set_id);
                if (!keep.contains(set_id))
                    victims.push_back(next);
                key = next;
                cur = key.data();
            }
            for (const auto& k : victims)
                (void)bpf_map_delete_elem(m.get(), k.data());
        }
    }

    std::string elf_;
    fs::path pin_root_, meta_dir_, pin_dir_;
    bpf_object* obj_ = nullptr;
};

} // namespace

// Sets dynamiques épinglés, sans l'objet BPF en mémoire (slow path du démon) :
// on ouvre les maps épinglées sous <pin_root>/v<ABI>/ par BPF_OBJ_GET.
namespace {
fs::path dyn_map_path(const fs::path& pin_root, const char* name) {
    return pin_root / std::format("v{}", LFW_ABI_VERSION) / name;
}
Fd open_dyn_map(const fs::path& pin_root, ir::SetKind kind) {
    return Fd(::bpf_obj_get(dyn_map_path(pin_root, kind == ir::SetKind::Cidr ? "lfw_dyn_cidrs" : "lfw_dyn_ports").c_str()));
}
} // namespace

std::expected<void, std::string> dyn_set_op(fs::path pin_root, std::uint32_t set_id, ir::SetKind kind,
                                            std::string_view elem, bool add,
                                            std::optional<std::chrono::seconds> timeout) {
    auto e = parse_elem(set_id, kind, elem);
    if (!e)
        return std::unexpected(e.error());
    const Fd m = open_dyn_map(pin_root, kind);
    if (m.get() < 0)
        return std::unexpected(std::string("maps des sets dynamiques introuvables : configuration chargée ?"));
    if (!add) {
        const int rc = e->cidr ? bpf_map_delete_elem(m.get(), &*e->cidr) : bpf_map_delete_elem(m.get(), &*e->port);
        if (rc && errno != ENOENT)
            return fail("suppression", errno);
        return {};
    }
    // Même horloge que bpf_ktime_get_ns() : CLOCK_MONOTONIC.
    // M12: cap TTL at 10 years and compute in unsigned u64 (no signed overflow UB).
    constexpr std::uint64_t max_dyn_ttl_s = 10ull * 365 * 86400;
    lfw_u64 expires = 0;
    if (timeout) {
        if (timeout->count() <= 0 || static_cast<std::uint64_t>(timeout->count()) > max_dyn_ttl_s)
            return std::unexpected(std::format("timeout hors bornes (1..{}s)", max_dyn_ttl_s));
        timespec ts{};
        clock_gettime(CLOCK_MONOTONIC, &ts);
        const lfw_u64 now_s = ts.tv_sec > 0 ? static_cast<lfw_u64>(ts.tv_sec) : 0;
        const lfw_u64 now_ns = ts.tv_nsec > 0 ? static_cast<lfw_u64>(ts.tv_nsec) : 0;
        expires = (now_s + static_cast<lfw_u64>(timeout->count())) * 1'000'000'000ull + now_ns;
    }
    const int rc = e->cidr ? bpf_map_update_elem(m.get(), &*e->cidr, &expires, BPF_ANY)
                           : bpf_map_update_elem(m.get(), &*e->port, &expires, BPF_ANY);
    if (rc)
        return errno == E2BIG || errno == ENOSPC ? std::unexpected(std::string("set plein : taille max atteinte (3.4)"))
                                                 : fail("ajout", errno);
    return {};
}

std::expected<bool, std::string> dyn_set_contains(fs::path pin_root, std::uint32_t set_id, ir::SetKind kind,
                                                  std::string_view elem) {
    auto e = parse_elem(set_id, kind, elem);
    if (!e)
        return std::unexpected(e.error());
    const Fd m = open_dyn_map(pin_root, kind);
    if (m.get() < 0)
        return std::unexpected(std::string("maps des sets dynamiques introuvables : configuration chargée ?"));
    lfw_u64 exp = 0;
    const int rc = e->cidr ? bpf_map_lookup_elem(m.get(), &*e->cidr, &exp) : bpf_map_lookup_elem(m.get(), &*e->port, &exp);
    if (rc)
        return false; // absent
    if (!exp)
        return true; // sans expiration
    timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const lfw_u64 now = static_cast<lfw_u64>(ts.tv_sec) * 1'000'000'000ull + static_cast<lfw_u64>(ts.tv_nsec);
    return exp > now; // expiré = absent
}

std::size_t reap_expired_conns(const fs::path& pin_root, ConnsReapCursor& cursor, std::size_t scan_budget) {
    if (scan_budget == 0)
        return 0;
    const Fd m(::bpf_obj_get(dyn_map_path(pin_root, "lfw_conns").c_str()));
    if (!m) {
        cursor.active = false;
        return 0;
    }
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    const lfw_u64 now_ns = static_cast<lfw_u64>(ts.tv_sec > 0 ? ts.tv_sec : 0) * 1'000'000'000ull +
                           static_cast<lfw_u64>(ts.tv_nsec > 0 ? ts.tv_nsec : 0);
    std::vector<lfw_conns_key> expired;
    lfw_conns_key next{};
    lfw_conns_key last_kept{};
    bool has_last_kept = false;
    bool wrapped = false;
    std::size_t scanned = 0;
    while (scanned < scan_budget) {
        if (bpf_map_get_next_key(m.get(), cursor.active ? &cursor.last : nullptr, &next) != 0) {
            wrapped = true;
            break;
        }
        cursor.last = next;
        cursor.active = true;
        ++scanned;
        lfw_u64 tat = 0;
        if (bpf_map_lookup_elem(m.get(), &next, &tat) == 0 && tat <= now_ns) {
            expired.push_back(next);
        } else {
            last_kept = next;
            has_last_kept = true;
        }
    }
    if (wrapped) {
        cursor.active = false;
    } else if (!expired.empty() &&
               std::bit_cast<std::array<std::uint8_t, sizeof(lfw_conns_key)>>(expired.back()) ==
                   std::bit_cast<std::array<std::uint8_t, sizeof(lfw_conns_key)>>(cursor.last)) {
        // Keep a surviving anchor key so the next sweep resumes without restarting at bucket 0.
        if (has_last_kept)
            cursor.last = last_kept;
        else if (expired.size() > 1)
            expired.pop_back();
        else
            cursor.active = false;
    }
    for (const auto& k : expired)
        (void)bpf_map_delete_elem(m.get(), &k);
    return expired.size();
}

std::unique_ptr<Loader> make_loader(std::string bpf_elf, fs::path pin_dir, fs::path meta_dir) {
    return std::make_unique<BpfLoader>(std::move(bpf_elf), std::move(pin_dir), std::move(meta_dir));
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
    std::expected<void, std::string> promote(std::uint32_t, const compiler::MapImage&) override { return unavailable(); }
    std::expected<void, std::string> abort_canary(std::uint32_t, const compiler::MapImage*) override { return unavailable(); }
    std::expected<void, std::string> set_remove(std::uint32_t, ir::SetKind, std::string_view) override { return unavailable(); }
    std::expected<void, std::string> set_flush(std::uint32_t, ir::SetKind) override { return unavailable(); }
    std::expected<StatsSnapshot, std::string> read_stats() const override { return unavailable(); }
    std::expected<std::vector<FlowEntry>, std::string> read_flows() const override { return unavailable(); }
};

} // namespace

std::unique_ptr<Loader> make_loader(std::string, fs::path, fs::path) {
    return std::make_unique<NoBpf>();
}

std::expected<void, std::string> dyn_set_op(fs::path, std::uint32_t, ir::SetKind, std::string_view, bool,
                                            std::optional<std::chrono::seconds>) {
    return std::unexpected(std::string("lfwall compilé sans libbpf : sets dynamiques indisponibles"));
}

std::expected<bool, std::string> dyn_set_contains(fs::path, std::uint32_t, ir::SetKind, std::string_view) {
    return std::unexpected(std::string("lfwall compilé sans libbpf : sets dynamiques indisponibles"));
}

std::size_t reap_expired_conns(const fs::path&, ConnsReapCursor&, std::size_t) { return 0; }

#endif

} // namespace fw::daemon
