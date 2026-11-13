--!strict
-- advanced.luau - inspection entry points for rules.fw.
--
-- Contract (SPEC 4.1):
--   * one GLOBAL function per `inspect` rule, named exactly like the rule;
--   * exactly one parameter, `pkt`;
--   * return a boolean: true = drop, false = allow;
--   * returning nil (or nothing) means "no opinion": the chain policy applies
--     and a warning is emitted.
--
-- The binding is static and checked at load time, in both directions: an
-- inspect rule without a function is an error, and a global function without
-- a matching inspect rule is an error too. Helpers must therefore be `local`.
--
-- The script is compiled to native code (Luau CodeGen, optimization level 2)
-- and runs in a seccomp'd, capability-less worker under a CPU budget of
-- 50-100 ms. It never parses anything itself: `pkt` is pre-parsed by the
-- daemon from the uploaded slice (at most 256 bytes).
--
-- Shape of `pkt` (all sub-tables are optional, present only when parseable):
--   pkt.hook    "ingress" | "egress"
--   pkt.iface   interface name
--   pkt.len     real L3 length received (never the declared header length)
--   pkt.rule    name of the rule that triggered the upload
--   pkt.eth     { src, dst, vlan? }
--   pkt.ip      { src, dst, proto, frag }
--   pkt.tcp     { sport, dport, flags, seq, ack }   flags: "SYN", "SYN|ACK", ...
--   pkt.udp     { sport, dport }
--   pkt.icmp    { typ, code }
--   pkt.dns     { qname, qtype, is_response }
--   pkt.tls     { sni?, version? }
--   pkt.http    { method?, host?, path? }
--   pkt.header  buffer   raw L2+L3+L4 header
--   pkt.body    buffer   raw payload after the L4 header
--
-- Available API: fw.log(level, message, fields?) and
-- fw.set(name):contains(elem) / :add(elem, ttl?) / :remove(elem).

-- Helpers are `local`: a global function without an inspect rule is a
-- load-time error.
local ADMIN_PREFIX = "10."

local function is_admin(ip: string): boolean
    return ip:sub(1, #ADMIN_PREFIX) == ADMIN_PREFIX
end

-- rule "bf_ssh" inspect tcp port 22 conns 10/1m with ttl 1m, limit 100/s;
--
-- The rule only fires once a source exceeds 10 new connections per minute, so
-- this function sees the brute-force candidate, not every SSH packet. Drop
-- bare SYNs coming from outside the admin networks; the verdict is cached for
-- the rule's TTL, so the slow path runs once per flow, not once per packet.
function bf_ssh(pkt): boolean
    if pkt.tcp == nil then
        return false -- not TCP: nothing to decide here
    end
    if pkt.tcp.flags ~= "SYN" then
        return false -- mid-handshake: the flow is already being decided
    end
    return not is_admin(pkt.ip.src)
end

-- rule "dns_tunnel" inspect udp port 53 with ttl 30s, limit 50/s, log;
--
-- Long TXT queries are the classic DNS exfiltration shape. Log the decision
-- with structured fields so `lfwall monitor` shows why the flow was dropped.
function dns_tunnel(pkt): boolean
    local dns = pkt.dns
    if dns == nil then
        return false -- not a DNS message we could parse
    end
    if dns.qtype == 16 and #dns.qname > 60 then
        fw.log("warn", "suspicious TXT query", {
            qname = dns.qname,
            src = pkt.ip.src,
            iface = pkt.iface,
        })
        return true -- drop
    end
    return false -- allow
end

-- rule "tls_sni" inspect tcp dport 443 with ttl 5m, limit 200/s;
--
-- A ClientHello without SNI is either a scanner or a domain-fronting client.
-- `pkt.tls` is only present when the slice actually contains a ClientHello,
-- so a truncated upload simply yields "no opinion" (allow, per this rule).
function tls_sni(pkt): boolean
    if pkt.tls == nil then
        return false
    end
    return pkt.tls.sni == nil
end
