// lfwall-inspect : worker d'inspection Luau (spec 8.1, slow-path).
//
// Usage : lfwall-inspect --fd N   (N = extrémité d'un socketpair SEQPACKET)
//
// Le parsing des paquets reste ici (dans Inspector::call) : jamais côté parent.
//
// Ordre de démarrage (impératif) :
//   1. recevoir INIT, construire l'Inspector (CodeGen eager) ;
//   2. envoyer READY ;
//   3. verrouillage (no_new_privs + seccomp) — après le CodeGen, qui a besoin de mmap exécutable ;
//   4. boucle EVENT -> VERDICT jusqu'à EOF.
// Sortie non nulle sur message mal formé ou hors borne (le parent relance un worker).

#include "daemon/seccomp.hpp"
#include "daemon/worker_proto.hpp"
#include "luau/inspect.hpp"

#include <cstdlib>
#include <cstring>
#include <exception>
#include <memory>
#include <print>
#include <string>

namespace {

using namespace fw::daemon;

int fail(std::string_view what) {
    std::println(stderr, "lfwall-inspect : {}", what);
    return 1;
}

bool reply(int fd, const std::expected<std::vector<std::uint8_t>, std::string>& msg) {
    return msg && send_msg(fd, *msg);
}

} // namespace

int main(int argc, char** argv) {
    int fd = -1;
    if (argc == 3 && std::strcmp(argv[1], "--fd") == 0) {
        char* end = nullptr;
        const long v = std::strtol(argv[2], &end, 10);
        if (end && *end == '\0' && v >= 0 && v < 65536)
            fd = static_cast<int>(v);
    }
    if (fd < 0)
        return fail("usage : lfwall-inspect --fd N");

    // 1. INIT -> Inspector.
    const auto raw = recv_msg(fd);
    if (!raw)
        return raw.error().status == RecvStatus::Eof ? 0 : fail(raw.error().message);
    if (raw->type != MsgType::Init)
        return fail("INIT attendu");
    const auto init = decode_init(raw->body);
    if (!init)
        return fail(init.error());

    std::unique_ptr<fw::luau::Inspector> vm;
    std::string err;
    try {
        const fw::luau::Script script{.path = "<init>", .bytecode = init->bytecode, .functions = {}};
        vm = std::make_unique<fw::luau::Inspector>(script, std::chrono::milliseconds(init->budget_ms),
                                                   static_cast<std::size_t>(init->mem_limit));
    } catch (const std::exception& e) {
        err = e.what();
    }
    // M4.2 : fw.log() du script → message LOG sur le canal existant (send
    // autorisé sous seccomp : le socketpair préexiste).
    if (vm)
        vm->on_log = [fd](std::uint8_t level, const std::string& msg, const std::string& fields) {
            if (auto enc = encode(LogMsg{.level = level, .msg = msg, .fields = fields}))
                (void)send_msg(fd, *enc); // best-effort : un log perdu ne tue pas le worker
        };

    // 2. READY.
    if (err.size() > 4096)
        err.resize(4096);
    if (!reply(fd, encode(ReadyMsg{.ok = vm != nullptr, .err = err})))
        return fail("envoi de READY impossible");
    if (!vm)
        return fail(err);

    // 3. Verrouillage.
    // Fail-closed : sans verrouillage, le worker ne sert aucun événement.
    if (const auto locked = lock_down(); !locked)
        return fail("verrouillage seccomp impossible : " + locked.error());

    // 4. Boucle d'événements.
    for (;;) {
        const auto m = recv_msg(fd);
        if (!m)
            return m.error().status == RecvStatus::Eof ? 0 : fail(m.error().message);
        if (m->type != MsgType::Event)
            return fail("EVENT attendu");
        const auto ev = decode_event(m->body);
        if (!ev)
            return fail(ev.error());

        const fw::luau::InspectEvent ie{.hook = ev->hook, .iface = ev->iface, .rule = ev->rule,
                                        .frame = ev->frame, .ip_len = ev->ip_len};
        const auto verdict = vm->call(ie);
        if (!reply(fd, encode(to_verdict_msg(ev->req_id, verdict))))
            return fail("envoi de VERDICT impossible");
    }
}
