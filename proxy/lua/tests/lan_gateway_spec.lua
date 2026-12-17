-- Unit tests for init.lua's address-list matching (trusted IPs and LAN gateways,
-- enhancement 15). Run under OpenResty's `resty`:
--
--   docker run --rm -v "$PWD/proxy/lua:/lua:ro" openresty/openresty:alpine \
--     resty --shdict 'config_cache 1m' /lua/tests/lan_gateway_spec.lua

package.path = "/lua/?.lua;" .. package.path
local init = require "init"

local failures = 0
local function check(name, cond)
    if cond then
        print("ok   - " .. name)
    else
        failures = failures + 1
        print("FAIL - " .. name)
    end
end

-- ip_in_list(): exact addresses and CIDR ranges, v4 and v6.
local list = { "192.168.0.1", "10.0.0.0/30", "fd00:1::/64" }
check("exact IPv4 address matches", init.ip_in_list("192.168.0.1", list))
check("another LAN address doesn't", not init.ip_in_list("192.168.0.109", list))
check("inside an IPv4 range matches", init.ip_in_list("10.0.0.3", list))
check("just outside an IPv4 range doesn't", not init.ip_in_list("10.0.0.4", list))
check("inside an IPv6 range matches", init.ip_in_list("fd00:1::5", list))
check("outside an IPv6 range doesn't", not init.ip_in_list("fd00:2::5", list))
check("a public address doesn't", not init.ip_in_list("203.0.113.9", list))
check("an empty list matches nothing", not init.ip_in_list("192.168.0.1", {}))
check("no list matches nothing", not init.ip_in_list("192.168.0.1", nil))
check("no IP matches nothing", not init.ip_in_list(nil, list))
check("junk entries are skipped", init.ip_in_list("192.168.0.1", { false, "not-an-ip/8", "192.168.0.1" }))

-- is_lan_gateway() reads the cached list (config_cache "lan_gateways").
local cache = ngx.shared.config_cache
if cache then
    cache:set("lan_gateways", '["192.168.0.1"]')
    check("is_lan_gateway: the cached gateway", init.is_lan_gateway("192.168.0.1"))
    check("is_lan_gateway: not another address", not init.is_lan_gateway("192.168.0.2"))
    check("is_lan_gateway: not a trusted IP", not init.is_trusted_ip("192.168.0.1"))
    cache:delete("lan_gateways")
    check("is_lan_gateway: nothing cached, nothing matches", not init.is_lan_gateway("192.168.0.1"))
else
    print("skip - is_lan_gateway (run with --shdict 'config_cache 1m')")
end

if failures > 0 then
    print(failures .. " failure(s)")
    os.exit(1)
end
print("all passed")
