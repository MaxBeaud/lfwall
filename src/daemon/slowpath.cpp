#include "daemon/slowpath.hpp"

#include "common/fd.hpp"
#include "common/json.hpp"
#include "common/net.hpp"
#include "common/parse.hpp"
#include "daemon/dns_resolver.hpp"
#include "daemon/logging.hpp"
#include "daemon/state.hpp"
#include "daemon/worker_proto.hpp"

#include <fcntl.h>
#include <net/if.h>
#include <sys/epoll.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <format>
#include <print>
#include <thread>
#include <unordered_map>
#include <vector>

#if LFWALL_HAVE_LIBBPF
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#endif

namespace fw::daemon {

std::filesystem::path default_inspect_bin() {
    if (const char* p = std::getenv("LFWALL_INSPECT_BIN"); p && *p)
        return p;
    return "/usr/local/libexec/lfwall/lfwall-inspect";
}

lfw_verdict_key flow_key_from_event(const lfw_event& ev) noexcept {
    // Orientée « telle que vue » PLUS le site d'attachement (ifindex, hook,
    // S1) : le noyau cherche exactement ces champs (bpf.c, candidat inspect,
    // fk.ifindex/fk.hook). Aucun réordonnancement canonique ici —
    // l'apprentissage et la consultation partagent la même clé par
    // (interface, hook) [cache épinglé `lfw_verdicts`, 3.6].
    lfw_verdict_key k{};
    k.flow.family = ev.family;
    k.flow.proto = ev.proto;
    k.flow.sport = ev.sport;
    k.flow.dport = ev.dport;
    std::ranges::copy(ev.src, k.flow.src);
    std::ranges::copy(ev.dst, k.flow.dst);
    k.ifindex = ev.ifindex;
    k.hook = ev.hook;
    return k;
}

std::expected<std::shared_ptr<const SlowPathSnapshot>, std::string> build_snapshot(const std::uint32_t epoch,
                                                                                   const Store& store,
                                                                                   std::string& warn) {
    const auto st = store.state();
    if (!st)
        return std::unexpected(std::format("état : {}", st.error()));
    auto snap = std::make_shared<SlowPathSnapshot>();
    snap->epoch = epoch;
    snap->generation = st->generation;
    snap->active_revision = st->active;
    if (st->canary)
        snap->canary_revision = st->canary->revision;
    if (!st->active && !st->canary) // rien de déployé : snapshot vide (l'appelant décide si c'est anomalie)
        return snap;

    const auto populate_chains_and_rules = [](const ir::Config& cfg,
                                              std::map<std::pair<std::uint32_t, unsigned>, SlowPathChainInfo>& chains,
                                              std::map<std::uint32_t, SlowPathRuleInfo>& rules) {
        for (const auto& c : cfg.chains) {
            SlowPathChainInfo ci;
            ci.policy_verdict = c.policy.verdict == ir::Verdict::Allow    ? LFW_ALLOW
                                : c.policy.verdict == ir::Verdict::Drop   ? LFW_DROP
                                : c.policy.verdict == ir::Verdict::Reject ? LFW_REJECT
                                                                          : LFW_INSPECT;
            // Policy non-inspect : pas de fonction — le fallback est le verdict lui-même.
            ci.policy_function = c.policy.verdict == ir::Verdict::Inspect ? c.policy_function() : "";
            ci.name = c.name;
            ci.log_rate = c.policy.mods.log_rate;
            ci.ruleset = c.policy.ruleset;
            ci.comment = c.policy.mods.comment;
            std::uint32_t ifindex = 0;
            if (!c.iface.empty()) {
                ifindex = ::if_nametoindex(c.iface.c_str());
                if (!ifindex)
                    continue; // interface absente : aucune chaîne correspondante côté noyau non plus
            }
            chains[{ifindex, static_cast<unsigned>(c.hook)}] = std::move(ci);
            for (const auto& r : c.rules)
                rules[r.id] = {r.name, r.mods.ttl_s.value_or(ir::default_inspect_ttl_s), r.mods.log_rate, r.ruleset,
                               r.mods.comment};
        }
    };

    const auto load_sets_and_script = [&](const Revision& rev) {
        const auto img = fw::compiler::compile(rev.config);
        for (const auto& s : rev.config.sets) {
            SlowPathSetInfo si{.kind = s.kind, .dynamic = s.dynamic};
            if (const auto it = img.dynamic_ids.find(s.name); it != img.dynamic_ids.end())
                si.id = it->second;
            else if (const auto it2 = img.set_ids.find(s.name); it2 != img.set_ids.end())
                si.id = it2->second;
            if (!s.dynamic) {
                si.cidrs = s.cidrs;
                si.ports = s.ports;
            }
            snap->sets[s.name] = std::move(si);
        }
        // Script : le frontend résout un chemin explicite, sinon `<fichier>.luau`
        // à côté du .fw (frontend.cpp) — règle reproduite ici, la requête stockée
        // ne garde que ce que la CLI a passé. Relecture du .luau seul (jamais des
        // .fw, 3.4) ; illisible/invalide : alerte, tout inspect prend la policy.
        std::filesystem::path script_path = rev.request.script;
        if (script_path.empty() && !rev.request.file.empty()) {
            auto candidate = std::filesystem::path(rev.request.file);
            candidate.replace_extension(".luau");
            std::error_code ec;
            if (std::filesystem::exists(candidate, ec))
                script_path = candidate;
        }
        if (!script_path.empty()) {
            fw::Diagnostics d;
            // Relecture à CHAQUE rafraîchissement d'époque : le contrôle de
            // confiance (fichier racine, non inscriptible) et la lecture se font
            // sur le même descripteur — pas de fenêtre TOCTOU (S6).
            if (auto s = luau::load_script(script_path, d, /*confiance=*/true))
                snap->script = std::move(*s);
            else {
                warn = std::format("script {} inutilisable ({} diagnostic(s) — tout inspect prend la policy)",
                                   script_path.string(), d.sorted().size());
            }
        }
    };

    if (st->active) {
        const auto rev = store.revision(st->active);
        if (!rev)
            return std::unexpected(std::format("révision {} : {}", st->active, rev.error()));
        populate_chains_and_rules(rev->config, snap->chains, snap->rules);
        load_sets_and_script(*rev);
    }

    if (st->canary) {
        for (const auto& ifname : st->canary->ifaces) {
            if (const auto idx = ::if_nametoindex(ifname.c_str()); idx != 0)
                snap->canary_ifindices.insert(idx);
        }
        const auto crev = store.revision(st->canary->revision);
        if (!crev)
            return std::unexpected(std::format("révision canary {} : {}", st->canary->revision, crev.error()));
        populate_chains_and_rules(crev->config, snap->canary_chains, snap->canary_rules);
        if (!st->active)
            load_sets_and_script(*crev);
    }
    return snap;
}

#ifdef LFWALL_HAVE_LIBBPF

namespace {

bool is_canary_iface(const SlowPathSnapshot& snap, std::uint32_t ifindex) noexcept {
    return ifindex != 0 && snap.canary_ifindices.contains(ifindex);
}

// Résolution de la policy pour un (ifindex, hook) : chaîne la plus spécifique
// d'abord (même règle que decide(), bpf.c), sinon rien. Utilise l'overlay canary
// quand l'interface est routée vers la génération canary.
const SlowPathChainInfo* find_chain(const SlowPathSnapshot& snap, std::uint32_t ifindex, unsigned hook) {
    const auto& chains = is_canary_iface(snap, ifindex) ? snap.canary_chains : snap.chains;
    if (const auto it = chains.find({ifindex, hook}); it != chains.end())
        return &it->second;
    if (ifindex != 0)
        if (const auto it = chains.find({0, hook}); it != chains.end())
            return &it->second;
    return nullptr;
}

const SlowPathRuleInfo* find_rule(const SlowPathSnapshot& snap, std::uint32_t ifindex, std::uint32_t rule_id) {
    const auto& rules = is_canary_iface(snap, ifindex) ? snap.canary_rules : snap.rules;
    if (const auto it = rules.find(rule_id); it != rules.end())
        return &it->second;
    return nullptr;
}

// Même horloge que bpf_ktime_get_ns() (CLOCK_MONOTONIC) : le noyau compare
// expires_ns à bpf_ktime_get_ns().
std::uint64_t mono_ns() noexcept {
    timespec ts{};
    ::clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<std::uint64_t>(ts.tv_sec) * 1'000'000'000ull + static_cast<std::uint64_t>(ts.tv_nsec);
}

// Étiquette epoll : genre de source sur les 32 bits hauts, fd en dessous.
enum class Src : std::uint64_t { Timer = 0, Ring = 1, Worker = 2 };
constexpr std::uint64_t tag(const Src k, const int fd) {
    return (static_cast<std::uint64_t>(k) << 32) | static_cast<unsigned>(fd);
}
constexpr std::pair<Src, int> untag(const std::uint64_t v) {
    return {static_cast<Src>(v >> 32), static_cast<int>(v & 0xffff'ffff)};
}

struct Pending {
    std::uint64_t req_id = 0;
    lfw_verdict_key key{};  // clé complète du cache : flow + (ifindex, hook)
    std::uint32_t generation = 0;  // époque de l'événement (estampée dans le cache)
    std::uint32_t active_gen = 0;  // lfw_active vu à l'envoi (réponse rejetée s'il a changé)
    std::uint32_t ttl_s = ir::default_inspect_ttl_s;
    std::uint32_t ifindex = 0;   // doublon de key.ifindex : résolution de chaîne (find_chain)
    unsigned hook = 0;           // doublon de key.hook : résolution de chaîne (find_chain)
    std::string rule;
    std::uint32_t rule_id = 0; // S8 : clé GCRA des fw.log de la requête en vol (bit 31, fwlog_gcra_key)
    std::chrono::steady_clock::time_point deadline;
};

struct WorkerSlot {
    std::optional<Worker> worker;
    bool busy = false;
};

} // namespace

// --- M4.1 : fan-out des événements de log vers les abonnés `monitor` ----------

void LogEventQueue::push(LogEvent ev) {
    {
        std::lock_guard lk(mu);
        if (q.size() >= cap_) {
            ++dropped_;
            return;
        }
        q.push_back(std::move(ev));
    }
    cv.notify_one();
}

std::optional<LogEvent> LogEventQueue::pop_for(std::chrono::milliseconds wait) {
    std::unique_lock lk(mu);
    if (!cv.wait_for(lk, wait, [this] { return !q.empty(); }))
        return std::nullopt;
    auto ev = std::move(q.front());
    q.pop_front();
    return ev;
}

std::uint64_t LogEventQueue::dropped() const {
    std::lock_guard lk(mu);
    return dropped_;
}

std::string log_event_json(const LogEvent& ev) {
    using namespace fw::json;
    static constexpr std::array<const char*, 4> verdicts{"allow", "drop", "inspect", "reject"};
    static constexpr std::array<const char*, 2> hooks{"ingress", "egress"};
    Object o{{"ts_ns", ev.ts_ns},
             {"epoch", ev.epoch},
             {"rule_id", ev.rule_id},
             {"rule", ev.rule},
             {"chain", ev.chain},
             {"iface", ev.iface},
             {"ruleset", ev.ruleset},
             {"hook", hooks[ev.hook & 1]},
             {"verdict", verdicts[ev.verdict < verdicts.size() ? ev.verdict : 2]},
             {"proto", ev.proto},
             {"family", ev.family},
             {"src", ev.src},
             {"dst", ev.dst},
             {"sport", ev.sport},
             {"dport", ev.dport},
             {"len", ev.len}};
    if (!ev.comment.empty())
        o.emplace_back("comment", ev.comment);
    return Value(std::move(o)).dump();
}

struct SlowPath::Impl {
    SlowPathOptions opts;
    std::unique_ptr<Spawner> spawner;
    std::atomic<bool> stop{false};
    std::thread thread;

    // Tout l'état qui suit n'est touché que par le fil du slow path.
    Fd epfd{-1};
    Fd timerfd{-1};
    std::shared_ptr<const SlowPathSnapshot> snapshot;
    std::unordered_map<int, WorkerSlot> workers; // fd → slot
    std::unordered_map<int, Pending> pending;    // fd → requête en vol (un worker : un appel)
    std::uint64_t next_req_id = 1;
    int rb_map_fd = -1; // possédé séparément : ring_buffer__free ne ferme pas le fd
    Fd verdicts_fd{-1};
    Fd epoch_fd{-1};
    Fd active_fd{-1};
    Fd active_if_fd{-1};
    void* ring = nullptr; // ring_buffer*
    // Alerte une seule fois par snapshot : un script absent ou un spawner en
    // rade gonflerait stderr à chaque événement.
    bool warned_no_script = false;
    std::uint32_t warned_stale_epoch = 0xFFFFFFFF;
    std::string spawn_warned;

    // M4.1 : abonnés `monitor` (accès multi-thread : propre mutex).
    std::mutex subs_mu;
    std::vector<std::weak_ptr<LogEventQueue>> log_subs;
    std::unordered_map<std::uint32_t, std::string> ifname_cache;

    // M11 + O9 + O10 + O11 + O55: bounded FIFO async worker queue for slow
    // SetOp work (DNS resolution + dyn_sets.json flock/fsync) so the slow-path
    // epoll loop never stalls. Jobs carry `epoch` and re-resolve `set_name`
    // against `async_snapshot` to drop stale mutations after reload/unload.
    struct AsyncSetJob {
        std::uint32_t epoch = 0;
        std::string set_name;
        std::string elem;
        bool add = true;
        bool is_domain = false;
        std::optional<std::chrono::seconds> ttl;
    };
    static constexpr std::size_t max_async_jobs = 256;
    static constexpr std::size_t max_domains_per_set = 64;
    std::mutex async_mu;
    std::condition_variable async_cv;
    std::deque<AsyncSetJob> async_jobs;
    std::shared_ptr<const SlowPathSnapshot> async_snapshot;
    std::thread async_thread;

    [[nodiscard]] bool enqueue_async_set(AsyncSetJob job) {
        {
            std::lock_guard lk(async_mu);
            if (async_jobs.size() >= max_async_jobs)
                return false; // O9: caller reports explicit error instead of silent ack.ok=1
            async_jobs.push_back(std::move(job));
        }
        async_cv.notify_one();
        return true;
    }

    void update_async_snapshot(const std::shared_ptr<const SlowPathSnapshot>& snap) {
        std::lock_guard lk(async_mu);
        async_snapshot = snap;
        async_jobs.clear(); // O10: drop queued jobs from superseded epoch
    }

    bool async_epoch_current(std::uint32_t epoch) {
        std::lock_guard lk(async_mu);
        return async_snapshot && async_snapshot->epoch == epoch;
    }

    void run_async_set_worker() {
        for (;;) {
            AsyncSetJob job;
            std::shared_ptr<const SlowPathSnapshot> cur_snap;
            {
                std::unique_lock lk(async_mu);
                async_cv.wait(lk, [&] { return stop.load() || !async_jobs.empty(); });
                if (stop && async_jobs.empty())
                    return;
                job = std::move(async_jobs.front());
                async_jobs.pop_front();
                cur_snap = async_snapshot;
            }
            // O10: drop stale jobs across reload/unload and re-resolve set_id from current snapshot.
            if (!cur_snap || cur_snap->epoch != job.epoch)
                continue;
            const auto sit = cur_snap->sets.find(job.set_name);
            if (sit == cur_snap->sets.end() || !sit->second.dynamic)
                continue;
            const std::uint32_t set_id = sit->second.id;
            const ir::SetKind kind = sit->second.kind;

            const Store store{opts.state_dir};
            if (job.is_domain) {
                if (kind != ir::SetKind::Cidr)
                    continue;
                const std::string persist_elem = std::format("domain:{}", job.elem);
                if (job.add) {
                    // O11: enforce per-set domain cap before resolving/persisting.
                    if (const auto persisted = store.dyn_sets()) {
                        if (const auto pit = persisted->find(job.set_name); pit != persisted->end()) {
                            std::size_t dom_count = 0;
                            bool already_present = false;
                            for (const auto& e : pit->second) {
                                if (is_domain_elem(e.elem)) {
                                    ++dom_count;
                                    if (e.elem == persist_elem)
                                        already_present = true;
                                }
                            }
                            if (!already_present && dom_count >= max_domains_per_set) {
                                std::println(stderr, "lfwalld : set '{}' : limite de {} domaines atteinte (ignoré : {})",
                                             job.set_name, max_domains_per_set, job.elem);
                                continue;
                            }
                        }
                    }
                    const auto sr = sync_domain_into_set(opts.pin_dir, set_id, job.elem, job.ttl);
                    // O11: persist only if DNS resolved >= 1 IP AND epoch is still current.
                    if (!sr || sr->cidrs.empty() || !async_epoch_current(job.epoch))
                        continue;
                    if (auto lk = store.lock())
                        (void)store.dyn_set_add(job.set_name, kind, persist_elem, job.ttl);
                } else {
                    if (auto lk = store.lock())
                        (void)store.dyn_set_remove(job.set_name, kind, persist_elem);
                    const auto res = resolve_domain(job.elem);
                    if (async_epoch_current(job.epoch)) {
                        for (const auto& c : res.cidrs)
                            (void)dyn_set_op(opts.pin_dir, set_id, ir::SetKind::Cidr, c.to_string(), false,
                                             std::nullopt);
                    }
                }
                continue;
            }
            if (!async_epoch_current(job.epoch))
                continue;
            if (auto lk = store.lock()) {
                if (job.add)
                    (void)store.dyn_set_add(job.set_name, kind, job.elem, job.ttl);
                else
                    (void)store.dyn_set_remove(job.set_name, kind, job.elem);
            }
        }
    }

    std::string cached_ifname(std::uint32_t ifindex) {
        if (const auto it = ifname_cache.find(ifindex); it != ifname_cache.end())
            return it->second;
        char ibuf[IF_NAMESIZE] = {};
        if (!::if_indextoname(ifindex, ibuf))
            return {}; // O39: never cache failed/empty lookups
        std::string name{ibuf};
        if (ifname_cache.size() >= 256)
            ifname_cache.clear(); // O39: cap cache growth
        ifname_cache.emplace(ifindex, name);
        return name;
    }

    // M4.2 : GCRA userspace par rule_id pour `with log rate N/s` — ne
    // s'applique qu'aux exporteurs (syslog/JSONL), pas au stream `monitor`.
    struct Gcra {
        std::uint64_t tat_ns = 0, interval_ns = 0, tolerance_ns = 0;
    };
    // M4.2 : GCRA userspace par clé — sert à la fois aux événements noyau
    // (`with log rate` : key = rule_id brut, 0 = policy) et, depuis S8, aux
    // lignes `fw.log` des workers Luau (key = fwlog_gcra_key(rule_id), bit 31
    // = espace distinct — cf. slowpath.hpp : ne JAMAIS mélanger les espaces).
    std::unordered_map<std::uint32_t, Gcra> log_gcra;

    // Budget GCRA de la clé donnée : true = dans le budget (et le fait
    // avancer). Sémantique identique entre les deux espaces de clés.
    [[nodiscard]] bool log_gcra_allow(const std::uint32_t key, const ir::Rate& rate) {
        const std::uint64_t window_ns = static_cast<std::uint64_t>(rate.window_s) * 1'000'000'000ull;
        const std::uint64_t count = std::max<std::uint64_t>(rate.count, 1);
        const std::uint64_t interval = std::max(window_ns / count, std::uint64_t{1});
        auto& g = log_gcra[key];
        if (!g.interval_ns) {
            g.interval_ns = interval;
            g.tolerance_ns = window_ns > interval ? window_ns - interval : 0;
        }
        const std::uint64_t now = mono_ns();
        const std::uint64_t t = std::max(g.tat_ns, now);
        if (t - now > g.tolerance_ns)
            return false; // au-delà du budget : pas d'export (le stream monitor a déjà reçu l'événement)
        g.tat_ns = t + interval;
        return true;
    }

    Impl(SlowPathOptions o, std::unique_ptr<Spawner> s) : opts(std::move(o)), spawner(std::move(s)) {}

    // --- Maps épinglées ---------------------------------------------------------

    [[nodiscard]] std::filesystem::path map_path(const char* name) const {
        return opts.pin_dir / std::format("v{}", LFW_ABI_VERSION) / name;
    }

    // Ouvre (au mieux) les maps épinglées : rien n'existe tant qu'aucune
    // configuration n'est déployée ; on retentera au tick suivant.
    void ensure_maps() {
        if (!epoch_fd)
            epoch_fd = Fd(::bpf_obj_get(map_path("lfw_epoch").c_str()));
        if (!active_fd)
            active_fd = Fd(::bpf_obj_get(map_path("lfw_active").c_str()));
        if (!active_if_fd)
            active_if_fd = Fd(::bpf_obj_get(map_path("lfw_active_if").c_str()));
        if (!verdicts_fd)
            verdicts_fd = Fd(::bpf_obj_get(map_path("lfw_verdicts").c_str()));
        if (ring || !epoch_fd || !verdicts_fd || !active_fd)
            return;
        rb_map_fd = ::bpf_obj_get(map_path("lfw_events").c_str());
        if (rb_map_fd < 0)
            return;
        ring = ring_buffer__new(rb_map_fd, on_sample, this, nullptr);
        if (!ring) {
            std::println(stderr, "lfwalld : ring buffer lfw_events indisponible : {}", std::strerror(errno));
            ::close(rb_map_fd);
            rb_map_fd = -1;
            return;
        }
        epoll_event e{.events = EPOLLIN};
        e.data.u64 = tag(Src::Ring, rb_map_fd);
        ::epoll_ctl(epfd.get(), EPOLL_CTL_ADD, rb_map_fd, &e);
    }

    void close_ring() {
        if (ring) {
            ring_buffer__free(static_cast<ring_buffer*>(ring));
            ring = nullptr;
        }
        if (rb_map_fd >= 0) {
            ::close(rb_map_fd);
            rb_map_fd = -1;
        }
    }

    // --- Époque / snapshot --------------------------------------------------------

    // Suit lfw_epoch : déploiement initial, reload, rollback, unload — rien
    // d'autre (l'époque est incrémentée AVANT chaque bascule, v5).
    void refresh_snapshot() {
        ensure_maps();
        if (!epoch_fd) { // rien d'épinglé : rien de déployé (ou déchargé)
            if (snapshot) {
                snapshot = nullptr;
                ifname_cache.clear();
                update_async_snapshot(nullptr);
                kill_workers("configuration déchargée");
            }
            return;
        }
        std::uint32_t zero = 0, epoch = 0;
        if (::bpf_map_lookup_elem(epoch_fd.get(), &zero, &epoch)) {
            if (snapshot) { // map disparue (unload) : plus rien de valable
                snapshot = nullptr;
                ifname_cache.clear();
                update_async_snapshot(nullptr);
                kill_workers("configuration déchargée");
            }
            return;
        }
        if (snapshot && snapshot->epoch == epoch)
            return;
        // L'état (state.json) est écrit APRÈS la bascule : bump → lfw_active →
        // attachements → save. Un instantané construit pendant cette fenêtre
        // porterait la NOUVELLE époque avec l'ANCIENNE config (voire aucune) —
        // et ne serait jamais reconstruit, l'époque ne bougeant plus. On
        // n'accepte donc un snapshot que si l'état décrit la génération
        // réellement active dans le noyau ; sinon on retente au tick suivant
        // (les événements de la fenêtre sont simplement perdus : on-miss).
        std::string warn;
        auto r = build_snapshot(epoch, Store(opts.state_dir), warn);
        if (!r) {
            std::println(stderr, "lfwalld : snapshot du slow path : {}", r.error());
            return;
        }
        if (!(*r)->active_revision && !(*r)->canary_revision) {
            if (warned_stale_epoch != epoch) {
                warned_stale_epoch = epoch;
                std::println(stderr, "lfwalld : époque {} : état sans révision active (écriture en cours ?)", epoch);
            }
            return;
        }
        const std::uint32_t active_gen = current_generation();
        const bool kernel_canary = has_canary_entries();
        const bool state_canary = (*r)->canary_revision != 0;
        if (active_gen != (*r)->generation || kernel_canary != state_canary) {
            if (warned_stale_epoch != epoch) {
                warned_stale_epoch = epoch;
                std::println(stderr, "lfwalld : époque {} : état en retard sur les maps (écriture en cours ?)", epoch);
            }
            return; // snapshot courant conservé : ses événements sont rejetés par l'époque
        }
        warned_stale_epoch = 0xFFFFFFFF; // réinitialisé à chaque acceptation
        if (!warn.empty())
            std::println(stderr, "lfwalld : {}", warn);
        std::println(stderr, "lfwalld : slow path : révision {} (époque {}, génération {}, script {}, {} règle(s))",
                     (*r)->active_revision, (*r)->epoch, (*r)->generation, (*r)->script ? "oui" : "non",
                     (*r)->rules.size());
        // Annulation à chaud (3.6) : workers de l'ancienne génération tués ;
        // leurs requêtes en vol sont périmées (réponse jamais écrite).
        kill_workers("rechargement à chaud");
        warned_no_script = !(*r)->script.has_value();
        spawn_warned.clear();
        ifname_cache.clear();
        snapshot = std::move(*r);
        update_async_snapshot(snapshot);
    }

    // --- Workers --------------------------------------------------------------------

    // Génération réellement active dans le noyau (lfw_active) : garde-fou
    // contre les événements/réponses qui traversent une bascule (l'époque est
    // incrémentée AVANT la bascule, un paquet des microsecondes du trou porte
    // la nouvelle époque mais a été jugé par l'ancienne config).
    [[nodiscard]] std::uint32_t current_generation() const {
        if (!active_fd)
            return 0xFFFFFFFF;
        std::uint32_t zero = 0, gen = 0;
        if (::bpf_map_lookup_elem(active_fd.get(), &zero, &gen))
            return 0xFFFFFFFF;
        return gen;
    }

    [[nodiscard]] bool has_canary_entries() const {
        if (!active_if_fd)
            return false;
        std::uint32_t next = 0;
        return ::bpf_map_get_next_key(active_if_fd.get(), nullptr, &next) == 0;
    }

    [[nodiscard]] std::vector<int> fd_list() const {
        std::vector<int> out;
        out.reserve(workers.size());
        for (const auto& [fd, s] : workers)
            out.push_back(fd);
        return out;
    }

    void kill_workers(const std::string_view why) {
        if (workers.empty())
            return;
        std::println(stderr, "lfwalld : arrêt des workers d'inspection ({})", why);
        for (const int fd : fd_list()) // copie : kill_slot modifie les maps
            kill_slot(fd);
    }

    // Tue un worker ; sa requête en vol (s'il y en a une) prend la policy.
    void kill_slot(const int fd, const std::string_view why = "worker perdu") {
        if (const auto it = pending.find(fd); it != pending.end()) {
            policy_fallback(it->second, why);
            pending.erase(it);
        }
        workers.erase(fd); // ~Worker : ferme la socket + KILL via le spawner
    }

    // Verdict d'une inspection sans avis : la policy de la chaîne (3.6 ét. 3) —
    // sauf policy `inspect` / chaîne absente : rien à mettre en cache, le noyau
    // reste sur on-miss et chaque paquet ré-escalade (borné par `with limit`).
    void policy_fallback(const Pending& p, const std::string_view why) {
        const auto snap = snapshot;
        if (!snap)
            return;
        const auto* ch = find_chain(*snap, p.ifindex, p.hook);
        if (!ch || ch->policy_verdict == LFW_INSPECT)
            return;
        write_verdict(p.key, p.generation, ch->policy_verdict, ir::default_inspect_ttl_s);
        std::println(stderr, "lfwalld : inspection : {} → policy (rule {})", why, p.rule);
    }

    void write_verdict(const lfw_verdict_key& key, const std::uint32_t generation, const std::uint8_t verdict,
                       const std::uint32_t ttl_s) {
        if (!verdicts_fd)
            return;
        lfw_cached_verdict v{};
        v.expires_ns = mono_ns() + static_cast<std::uint64_t>(ttl_s) * 1'000'000'000ull;
        v.generation = generation;
        v.verdict = verdict;
        if (::bpf_map_update_elem(verdicts_fd.get(), &key, &v, BPF_ANY))
            std::println(stderr, "lfwalld : écriture du verdict en cache : {}", std::strerror(errno));
    }

    // --- Événements --------------------------------------------------------------------

    static int on_sample(void* ctx, void* data, const std::size_t size) {
        // Perf #4 + O40: type-0 log events reserve only `offsetof(lfw_event, slice)`
        // bytes (68 B) in the ring buffer; type-1 inspect events reserve the full
        // `sizeof(lfw_event)`. Copy only the exact reserved prefix into a
        // zero-initialized `lfw_event` (no duplicate header struct, no tail-padding
        // over-read past the 68-byte allocation).
        static_assert(std::is_trivially_copyable_v<lfw_event>);
        constexpr std::size_t hdr_size = offsetof(lfw_event, slice);
        if (size < hdr_size)
            return 0;
        if (size >= sizeof(lfw_event)) {
            static_cast<Impl*>(ctx)->on_event(*static_cast<const lfw_event*>(data));
            return 0;
        }
        lfw_event ev{};
        // Bounded copy: `size >= hdr_size` verified above; `data` is libbpf's C ringbuf sample.
#pragma clang unsafe_buffer_usage begin
        std::memcpy(&ev, data, hdr_size);
#pragma clang unsafe_buffer_usage end
        if (ev.type != 0)
            return 0;
        ev.slice_len = 0;
        static_cast<Impl*>(ctx)->on_event(ev);
        return 0;
    }

    // M4.1 + Perf #3: check subscribers and GCRA rate-limit BEFORE formatting
    // strings or resolving interface names, avoiding wasted work on unwatched bursts.
    void fan_out_log(const SlowPathSnapshot& snap, const lfw_event& ev) {
        std::vector<std::shared_ptr<LogEventQueue>> active_subs;
        {
            std::lock_guard lk(subs_mu);
            for (auto it = log_subs.begin(); it != log_subs.end();) {
                if (auto q = it->lock()) {
                    active_subs.push_back(std::move(q));
                    ++it;
                } else {
                    it = log_subs.erase(it);
                }
            }
        }
        std::optional<ir::Rate> rate;
        if (ev.rule_id != 0) {
            if (const auto* ri = find_rule(snap, ev.ifindex, ev.rule_id))
                rate = ri->log_rate;
        } else if (const auto* ch = find_chain(snap, ev.ifindex, ev.hook)) {
            rate = ch->log_rate;
        }
        const bool allow_export = !rate || log_gcra_allow(ev.rule_id, *rate);
        if (active_subs.empty() && !allow_export)
            return;

        LogEvent le;
        le.ts_ns = ev.ts_ns;
        le.epoch = ev.generation;
        le.rule_id = ev.rule_id;
        le.ifindex = ev.ifindex;
        le.hook = ev.hook;
        le.verdict = ev.verdict;
        le.proto = ev.proto;
        le.family = ev.family;
        le.sport = ev.sport;
        le.dport = ev.dport;
        le.len = ev.len;
        le.iface = cached_ifname(ev.ifindex);
        if (ev.family == 4) {
            fw::net::IpAddr a4{.family = fw::net::Family::V4};
            std::ranges::copy(std::span{ev.src}.first(4), a4.bytes.begin());
            le.src = a4.to_string();
            std::ranges::copy(std::span{ev.dst}.first(4), a4.bytes.begin());
            le.dst = a4.to_string();
        } else if (ev.family == 6) {
            fw::net::IpAddr a6{.family = fw::net::Family::V6};
            std::ranges::copy(std::span{ev.src}.first(16), a6.bytes.begin());
            le.src = a6.to_string();
            std::ranges::copy(std::span{ev.dst}.first(16), a6.bytes.begin());
            le.dst = a6.to_string();
        }
        if (ev.rule_id != 0) {
            if (const auto* ri = find_rule(snap, ev.ifindex, ev.rule_id)) {
                le.rule = ri->name;
                le.ruleset = ri->ruleset;
                le.comment = ri->comment;
            }
        }
        if (const auto* ch = find_chain(snap, ev.ifindex, ev.hook)) {
            le.chain = ch->name;
            if (le.rule.empty()) {
                le.rule = std::format("policy_{}", ch->name);
                le.ruleset = ch->ruleset;
                le.comment = ch->comment;
            }
        }
        for (const auto& q : active_subs)
            q->push(le);
        if (allow_export)
            log_event(LogLevel::Info, log_event_json(le));
    }

    void on_event(const lfw_event& ev) {
        const auto snap = snapshot;
        if (!snap)
            return; // pas de snapshot valide : l'événement est perdu (on-miss déjà appliqué)
        if (ev.type != 1) {
            fan_out_log(*snap, ev); // événement de log : observabilité (M4.1)
            return;
        }
        if (ev.generation != snap->epoch)
            return; // événement d'une époque périmée : jamais traité (5.1)
        if (current_generation() != snap->generation)
            return; // bascule en cours (trou micro-seconde bump→bascule) : événement perdu
        if (pending.size() >= opts.max_pending)
            return; // saturé : le noyau a déjà appliqué on-miss (fail-closed, 3.6)

        // Résolution rule_id → nom de fonction, TTL ; rule_id 0 = policy inspect.
        std::string rule;
        std::uint32_t ttl_s = ir::default_inspect_ttl_s;
        if (ev.rule_id != 0) {
            const auto* ri = find_rule(*snap, ev.ifindex, ev.rule_id);
            if (!ri)
                return; // règle inconnue de la révision active : réponse ignorée de toute façon
            rule = ri->name;
            ttl_s = ri->ttl_s;
        } else {
            if (const auto* ch = find_chain(*snap, ev.ifindex, ev.hook))
                rule = ch->policy_function;
            else
                return; // pas de chaîne : événement incohérent avec la révision active
        }

        Pending p{.key = flow_key_from_event(ev), .generation = ev.generation, .ttl_s = ttl_s,
                  .ifindex = ev.ifindex, .hook = ev.hook, .rule = rule, .rule_id = ev.rule_id};

        // Worker disponible, sinon spawn (pool borné) ; en rade : policy + alerte.
        WorkerSlot* slot = nullptr;
        for (auto& [fd, s] : workers)
            if (!s.busy) {
                slot = &s;
                break;
            }
        int wfd = -1;
        if (slot) {
            wfd = slot->worker->fd();
        } else if (workers.size() < opts.max_workers) {
            if (!snap->script) {
                if (!warned_no_script) {
                    warned_no_script = true;
                    std::println(stderr, "lfwalld : inspection impossible (script absent) → policy");
                }
                policy_fallback(p, "script absent");
                return;
            }
            auto w = spawner->spawn(*snap->script, opts.budget, luau::Inspector::default_memory_limit,
                                    std::chrono::milliseconds(2000));
            if (!w) {
                if (spawn_warned != w.error()) { // même cause une seule fois (rafales de miss)
                    spawn_warned = w.error();
                    std::println(stderr, "lfwalld : lancement du worker impossible : {} → policy", w.error());
                }
                policy_fallback(p, "worker indisponible");
                return;
            }
            wfd = w->fd();
            epoll_event e{.events = EPOLLIN};
            e.data.u64 = tag(Src::Worker, wfd);
            ::epoll_ctl(epfd.get(), EPOLL_CTL_ADD, wfd, &e);
            const auto [it, inserted] = workers.emplace(wfd, WorkerSlot{std::move(*w), false});
            slot = &it->second;
        } else {
            return; // pool saturé : événement perdu (on-miss déjà appliqué)
        }

        std::string iface = cached_ifname(ev.ifindex);
        const std::size_t slice_n = std::min<std::size_t>(ev.slice_len, LFW_SLICE_MAX);
        EventMsg m{.req_id = next_req_id++, .hook = ev.hook ? ir::Hook::Egress : ir::Hook::Ingress,
                   .ip_len = ev.len, .iface = std::move(iface), .rule = std::move(rule),
                   .frame = std::vector<std::uint8_t>(std::from_range, std::span{ev.slice}.first(slice_n))};
        const auto msg = encode(m);
        if (!msg) {
            kill_slot(wfd, "EVENT non encodable");
            return;
        }
        if (auto s = send_msg(wfd, *msg); !s) {
            kill_slot(wfd, "EVENT non délivré");
            return;
        }
        p.req_id = m.req_id;
        p.active_gen = current_generation();
        p.deadline = std::chrono::steady_clock::now() + opts.worker_timeout;
        pending[wfd] = std::move(p);
        slot->busy = true;
    }

    // --- Réponses des workers ------------------------------------------------------------

    // M4.2 : un message LOG d'un worker (fw.log) devient un événement de log
    // côté exporteurs (syslog/JSONL). `fields` est un objet JSON sérialisé.
    // S8 : passage par le GCRA partagé (clé = fwlog_gcra_key(rule_id), bit 31
    // — cf. slowpath.hpp) : les appels fw.log ne sont pas des opcodes VM
    // budgétés (C purs, l'interruption ne survient qu'aux frontières GC), un
    // script bogué ou hostile ne doit pas pouvoir saturer les exporteurs.
    // Livraison au stream monitor inchangée : comme fan_out_log, le GCRA ne
    // plafonne que l'export. Débit : celui de la règle à l'origine de
    // l'inspection si elle fixe `with log rate`, sinon le plafond par défaut
    // (décision S8 : fw.log n'a pas de syntaxe dédiée dans la DSL v1).
    static constexpr ir::Rate fwlog_default_rate{.count = 20, .window_s = 1};

    void forward_worker_log(const LogMsg& lm, const std::uint32_t rule_id, const std::uint32_t ifindex = 0) {
        using namespace fw::json;
        static constexpr std::array<const char*, 4> levels{"debug", "info", "warn", "error"};
        Object o{{"type", "luau-log"},
                 {"ts_ns", mono_ns()},
                 {"level", levels[lm.level & 3]},
                 {"msg", lm.msg}};
        if (!lm.fields.empty())
            if (auto f = parse(lm.fields); f && f->is_object())
                for (const auto& [k, v] : f->as_object())
                    if (k != "type" && k != "ts_ns" && k != "level" && k != "msg")
                        o.emplace_back(k, v);
        std::optional<ir::Rate> rate = fwlog_default_rate;
        if (rule_id != 0) {
            if (const auto snap = snapshot)
                if (const auto* ri = find_rule(*snap, ifindex, rule_id); ri && ri->log_rate)
                    rate = *ri->log_rate;
        }
        if (!log_gcra_allow(fwlog_gcra_key(rule_id), *rate))
            return; // au-delà du budget : pas d'export (comme fan_out_log)
        log_event(static_cast<LogLevel>(lm.level & 3), Value(std::move(o)).dump());
    }

    static bool cidr_contains(const net::Cidr& outer, const net::Cidr& inner) noexcept {
        if (outer.addr.family != inner.addr.family || inner.prefix < outer.prefix)
            return false;
        const unsigned full = outer.prefix / 8u;
        const unsigned rem = outer.prefix % 8u;
        for (unsigned i = 0; i < full; ++i)
            if (outer.addr.bytes[i] != inner.addr.bytes[i])
                return false;
        if (rem) {
            const auto mask = static_cast<std::uint8_t>(0xFFu << (8u - rem));
            if ((outer.addr.bytes[full] & mask) != (inner.addr.bytes[full] & mask))
                return false;
        }
        return true;
    }

    static std::expected<bool, std::string> static_set_contains(const SlowPathSetInfo& si, std::string_view elem) {
        if (si.kind == ir::SetKind::Cidr) {
            auto c = net::Cidr::parse(elem);
            if (!c) {
                if (const auto ip = net::IpAddr::parse(elem))
                    c = net::Cidr{.addr = *ip, .prefix = static_cast<std::uint8_t>(ip->max_prefix())};
            }
            if (!c)
                return std::unexpected(std::format("invalid CIDR/IP: {}", elem));
            return std::ranges::any_of(si.cidrs, [&](const net::Cidr& entry) { return cidr_contains(entry, *c); });
        }
        const auto p = parse_uint<std::uint16_t>(elem);
        if (!p)
            return std::unexpected(std::format("invalid port: {}", elem));
        return std::ranges::any_of(si.ports, [&](const ir::PortRange& r) { return *p >= r.lo && *p <= r.hi; });
    }

    // D6: handle a worker SetOp (`fw.set`): `contains` (action 3) works on any
    // set (static or dynamic); `add`/`remove` require a `dynamic` set.
    void handle_set_op(int fd, std::span<const std::uint8_t> body,
                       const std::shared_ptr<const SlowPathSnapshot>& snap) {
        auto m = decode_setop(body);
        SetOpAck ack;
        if (!m) {
            ack.err = m.error();
        } else {
            ack.req_id = m->req_id;
            const auto it = snap ? snap->sets.find(m->set) : std::map<std::string, SlowPathSetInfo>::iterator{};
            if (!snap)
                ack.err = "no active configuration";
            else if (it == snap->sets.end())
                ack.err = std::format("unknown set '{}' in active revision", m->set);
            else if (m->action == 3) {
                auto c = it->second.dynamic
                             ? dyn_set_contains(opts.pin_dir, it->second.id, it->second.kind, m->elem)
                             : static_set_contains(it->second, m->elem);
                if (c)
                    ack.ok = *c ? 1 : 0;
                else
                    ack.err = c.error();
            } else if (!it->second.dynamic) {
                ack.err = std::format("set '{}' is static: only 'dynamic' sets can be mutated", m->set);
            } else if (is_domain_elem(m->elem)) {
                // M7.4 + M11: validate synchronously, offload DNS resolution +
                // persistence onto the async SetOp worker thread so the slow-path
                // epoll loop never blocks on network/disk I/O.
                const auto host = parse_domain_elem(m->elem);
                if (it->second.kind != ir::SetKind::Cidr) {
                    ack.err = std::format("set '{}' is a port set: domain elements require a CIDR set", m->set);
                } else if (!host) {
                    ack.err = std::format("invalid domain element '{}'", m->elem);
                } else {
                    std::optional<std::chrono::seconds> ttl;
                    if (m->action == 1 && m->timeout_s)
                        ttl = std::chrono::seconds(m->timeout_s);
                    if (enqueue_async_set(AsyncSetJob{.epoch = snap->epoch,
                                                      .set_name = m->set,
                                                      .elem = *host,
                                                      .add = m->action == 1,
                                                      .is_domain = true,
                                                      .ttl = ttl})) {
                        ack.ok = 1;
                    } else {
                        ack.err = "async set-op queue full";
                    }
                }
            } else {
                std::optional<std::chrono::seconds> ttl;
                if (m->action == 1 && m->timeout_s)
                    ttl = std::chrono::seconds(m->timeout_s);
                auto r = dyn_set_op(opts.pin_dir, it->second.id, it->second.kind, m->elem, m->action == 1, ttl);
                if (r) {
                    ack.ok = 1;
                    // M7.3 + M11 + O9: offload flock/fsync persistence off the epoll thread.
                    if (!enqueue_async_set(AsyncSetJob{.epoch = snap->epoch,
                                                       .set_name = m->set,
                                                       .elem = m->elem,
                                                       .add = m->action == 1,
                                                       .is_domain = false,
                                                       .ttl = ttl})) {
                        std::println(stderr, "lfwalld : file d'attente set-op pleine (persistance ignorée pour '{}')",
                                     m->set);
                    }
                } else {
                    ack.err = r.error();
                }
            }
        }
        if (auto enc = encode(ack))
            (void)send_msg(fd, *enc);
    }

    void on_worker_ready(const int fd) {
        // Tout ce qui est lisible est vidé (un verdict = un message SEQPACKET).
        for (;;) {
            const auto raw = recv_msg(fd, std::chrono::milliseconds(0));
            if (!raw) {
                if (raw.error().status == RecvStatus::Timeout)
                    return;
                kill_slot(fd, raw.error().status == RecvStatus::Eof ? "worker sorti" : "worker illisible");
                return;
            }
            const auto pit = pending.find(fd);
            if (raw->type == MsgType::Log) {
                // M4.2 : fw.log() — log applicatif, on ne tue pas le worker.
                // S8 : la règle visée est celle de la requête en vol (le
                // worker signe ses LOG de son contexte d'inspection) ;
                // hors inspection : clé de repli fwlog_gcra_key(0).
                if (auto lm = decode_log(raw->body))
                    forward_worker_log(*lm, pit != pending.end() ? pit->second.rule_id : 0,
                                       pit != pending.end() ? pit->second.ifindex : 0);
                continue;
            }
            if (raw->type == MsgType::SetOp) {
                // D6 : fw.set() — op sur set dynamique, avec réponse ack.
                handle_set_op(fd, raw->body, snapshot);
                continue;
            }
            if (raw->type != MsgType::Verdict || pit == pending.end()) {
                kill_slot(fd, "réponse inattendue");
                return;
            }
            auto v = decode_verdict(raw->body);
            if (!v || v->req_id != pit->second.req_id) {
                kill_slot(fd, "VERDICT invalide");
                return;
            }
            const Pending p = pit->second;
            pending.erase(pit);
            workers.at(fd).busy = false;
            // Réponse d'une bascule traversée pendant le vol : jamais écrite
            // (le paquet a été jugé par une config qui n'est plus active).
            if (current_generation() != p.active_gen)
                continue;
            if (v->result == VerdictResult::Allow)
                write_verdict(p.key, p.generation, LFW_ALLOW, p.ttl_s);
            else if (v->result == VerdictResult::Drop)
                write_verdict(p.key, p.generation, LFW_DROP, p.ttl_s);
            else if (v->result == VerdictResult::Reject)
                write_verdict(p.key, p.generation, LFW_REJECT, p.ttl_s);
            else
                policy_fallback(p, v->err.empty() ? "pas d'avis" : v->err);
        }
    }

    // --- Boucle ---------------------------------------------------------------------------

    void run() {
        epfd = Fd(::epoll_create1(EPOLL_CLOEXEC));
        timerfd = Fd(::timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK));
        if (!epfd || !timerfd) {
            std::println(stderr, "lfwalld : slow path : epoll/timerfd : {}", std::strerror(errno));
            return;
        }
        // Ticks réguliers : balayage des délais passés + suivi de l'époque.
        const auto tick_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(opts.tick).count();
        const itimerspec its{.it_interval = {.tv_sec = static_cast<time_t>(tick_ns / 1'000'000'000),
                                             .tv_nsec = static_cast<long>(tick_ns % 1'000'000'000)},
                             .it_value = {.tv_sec = 0, .tv_nsec = 1}};
        ::timerfd_settime(timerfd.get(), 0, &its, nullptr);
        epoll_event e{.events = EPOLLIN};
        e.data.u64 = tag(Src::Timer, timerfd.get());
        ::epoll_ctl(epfd.get(), EPOLL_CTL_ADD, timerfd.get(), &e);

        std::uint64_t ticks = 0;
        while (!stop) {
            epoll_event evs[16];
            const int n = ::epoll_wait(epfd.get(), evs, 16, static_cast<int>(opts.tick.count()));
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                std::println(stderr, "lfwalld : slow path : epoll : {}", std::strerror(errno));
                break;
            }
            bool timer = false;
            // Vue bornée sur les événements réellement rendus (n ≤ 16).
            const std::span<epoll_event> ready{evs};
            for (int i = 0; i < n; ++i) {
                const auto [kind, fd] = untag(ready[static_cast<std::size_t>(i)].data.u64);
                if (kind == Src::Worker)
                    on_worker_ready(fd);
                else if (kind == Src::Ring)
                    ring_buffer__consume(static_cast<ring_buffer*>(ring)); // événements accumulés
                else
                    timer = true;
            }
            if (!timer)
                continue; // epoll_wait a déjà la granularité du tick pour l'arrêt
            std::uint64_t fired = 0;
            if (::read(timerfd.get(), &fired, sizeof fired) < 0 && errno != EAGAIN)
                std::println(stderr, "lfwalld: slow path: timerfd read: {}", std::strerror(errno));
            ++ticks;
            // Balayage des délais passés : worker muet = tué, sa requête prend la policy.
            const auto now = std::chrono::steady_clock::now();
            for (const int fd : fd_list())
                if (const auto it = pending.find(fd); it != pending.end() && it->second.deadline < now)
                    kill_slot(fd, "worker muet (délai dépassé)");
            if (ticks % 8 == 0) // ~200 ms : suivi de l'époque (reload / rollback / unload)
                refresh_snapshot();
        }
        // Arrêt : workers tués (~Worker), requêtes en vol périmées (jamais écrites).
        for (const int fd : fd_list())
            workers.erase(fd);
        pending.clear();
        close_ring();
    }
};

SlowPath::SlowPath(SlowPathOptions opts, std::unique_ptr<Spawner> spawner)
    : impl_(std::make_unique<Impl>(std::move(opts), std::move(spawner))) {}

SlowPath::~SlowPath() {
    stop();
}

void SlowPath::start() {
    if (impl_->opts.inspect_bin.empty() || !impl_->spawner) {
        std::println(stderr, "lfwalld : slow path désactivé (pas de binaire d'inspection)");
        return;
    }
    impl_->async_thread = std::thread([p = impl_.get()] { p->run_async_set_worker(); });
    impl_->thread = std::thread([p = impl_.get()] { p->run(); });
}

void SlowPath::stop() noexcept {
    if (!impl_)
        return;
    {
        std::lock_guard lk(impl_->async_mu);
        impl_->stop = true;
    }
    impl_->async_cv.notify_all();
    if (impl_->thread.joinable())
        impl_->thread.join();
    if (impl_->async_thread.joinable())
        impl_->async_thread.join();
    // Spawner détruit après le fil : les ~Worker doivent encore pouvoir tuer.
    impl_->spawner = nullptr;
}

std::shared_ptr<LogEventQueue> SlowPath::subscribe_logs() {
    auto q = std::make_shared<LogEventQueue>(4096); // borné : au-delà, pertes comptées
    std::lock_guard lk(impl_->subs_mu);
    impl_->log_subs.emplace_back(q);
    return q;
}

#else // !LFWALL_HAVE_LIBBPF

struct SlowPath::Impl {
    SlowPathOptions opts;
    std::unique_ptr<Spawner> spawner;
};

SlowPath::SlowPath(SlowPathOptions opts, std::unique_ptr<Spawner> spawner)
    : impl_(std::make_unique<Impl>(std::move(opts), std::move(spawner))) {}

SlowPath::~SlowPath() = default;

void SlowPath::start() {
    std::println(stderr, "lfwalld : slow path indisponible (compilé sans libbpf)");
}

void SlowPath::stop() noexcept {}

std::shared_ptr<LogEventQueue> SlowPath::subscribe_logs() {
    return std::make_shared<LogEventQueue>(1); // sans libbpf : aucun événement n'arrivera
}

#endif

} // namespace fw::daemon
