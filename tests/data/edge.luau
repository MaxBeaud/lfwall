--!strict
-- Points d'entrée des règles inspect de edge.fw (exemple 3.9).

local function is_admin(ip: string): boolean
    return ip:sub(1, 3) == "10."
end

function bf_ssh(pkt)
    if pkt.tcp and pkt.tcp.flags == "SYN" and not is_admin(pkt.ip.src) then
        return true
    end
    return false
end

function dns_odd(pkt)
    -- Requêtes TXT vers des noms très longs : exfiltration probable.
    return pkt.dns ~= nil and pkt.dns.qtype == 16 and #pkt.dns.qname > 60
end

function tls_nonstd(pkt)
    return pkt.tls ~= nil and pkt.tls.sni == nil
end
