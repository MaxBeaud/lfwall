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

#include <charconv>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <memory>
#include <print>
#include <string>
#include <string_view>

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
    // argv est fourni par execve et borné par argc : l'accès est sûr par
    // construction (aucune longueur à vérifier au-delà de argc).
#pragma clang unsafe_buffer_usage begin
    if (argc == 3 && std::string_view{argv[1]} == "--fd") {
        // Analyse sans strtol : la vue porte la borne de l'argument.
        const std::string_view arg{argv[2]};
        long v = -1;
        const auto [end, ec] = std::from_chars(arg.begin(), arg.end(), v);
        if (ec == std::errc{} && end == arg.end() && v >= 0 && v < 65536)
            fd = static_cast<int>(v);
    }
#pragma clang unsafe_buffer_usage end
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
    // D6 : fw.set(name):add/remove/contains → SetOp vers le démon, ack synchrone.
    if (vm)
        vm->on_set_op = [fd](const std::string& set, std::uint8_t action, const std::string& elem,
                             std::uint64_t ttl_s) -> std::expected<bool, std::string> {
            static std::uint64_t next_id = 1;
            const std::uint64_t id = next_id++;
            auto enc = encode(SetOpMsg{.req_id = id, .action = action, .set = set, .elem = elem, .timeout_s = ttl_s});
            if (!enc)
                return std::unexpected(enc.error());
            if (auto s = send_msg(fd, *enc); !s)
                return std::unexpected(s.error());
            auto raw = recv_msg(fd, std::chrono::milliseconds(2000));
            if (!raw)
                return std::unexpected(raw.error().message);
            if (raw->type != MsgType::SetOpAck)
                return std::unexpected("réponse inattendue du démon (SetOpAck attendu)");
            auto ack = decode_setop_ack(raw->body);
            if (!ack)
                return std::unexpected(ack.error());
            if (ack->req_id != id)
                return std::unexpected("ack désynchronisé du démon");
            if (!ack->ok && !ack->err.empty())
                return std::unexpected(ack->err);
            return ack->ok != 0;
        };

    // 2. READY.
    if (err.size() > 4096)
        err.resize(4096);
    if (!reply(fd, encode(ReadyMsg{.ok = vm != nullptr, .err = err})))
        return fail("envoi de READY impossible");
    if (!vm)
        return fail(err);

    // 3. Verrouillage (S9, deux niveaux) : denylist KILL_PROCESS, puis
    // allowlist (défaut EPERM hors du profil de la boucle d'événements) — le
    // noyau prend l'action la plus sévère entre filtres empilés.
    // Fail-closed : sans verrouillage, le worker ne sert aucun événement.
    if (const auto locked = lock_down(); !locked)
        return fail("verrouillage seccomp impossible : " + locked.error());
    if (const auto filtré = apply_worker_allowlist(); !filtré)
        return fail("allowlist seccomp impossible : " + filtré.error());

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
