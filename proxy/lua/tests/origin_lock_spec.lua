-- Unit tests for origin_lock.lua: refuse connections that don't come from the CDN edge.
-- CI runs every *_spec.lua in the proxy image (the "Lua specs" step in .github/workflows/ci.yml).
-- The request (ngx.var, ngx.exit, ngx.req.is_internal) and waf.log_threat are stubbed. Run:
--
--   docker run --rm -v "$PWD/proxy/lua:/lua:ro" openresty/openresty:alpine resty /lua/tests/origin_lock_spec.lua

local logged = {}
package.loaded["waf"] = {
    log_threat = function(info) logged[#logged + 1] = info end,
}

package.path = "/lua/?.lua;" .. package.path
local origin_lock = require "origin_lock"

local failures = 0
local function check(name, cond)
    if cond then
        print("ok   - " .. name)
    else
        failures = failures + 1
        print("FAIL - " .. name)
    end
end

local exited, internal
ngx.exit = function(code) exited = code end
ngx.req.is_internal = function() return internal end

local function request(vars, is_internal)
    exited, internal, logged = nil, is_internal or false, {}
    ngx.var = vars
    origin_lock.check("gw_edge_cloudflare_lan", "cloudflare")
end

request({ gw_edge_cloudflare_lan = "1", uri = "/", realip_remote_addr = "172.68.1.1" })
check("from the edge: let through", exited == nil and #logged == 0)

request({ gw_edge_cloudflare_lan = "0", uri = "/.env", realip_remote_addr = "35.215.39.44" })
check("straight to the origin: refused with 403", exited == 403)
check("straight to the origin: recorded once", #logged == 1)
check("recorded as origin_bypass, low", logged[1] and logged[1].category == "origin_bypass" and logged[1].severity == "low")
check("the rule names the provider", logged[1] and logged[1].rule_name == "Origin lock: bypassed Cloudflare")
check("the record says where it connected from", logged[1] and logged[1].matched:find("35.215.39.44", 1, true) ~= nil)

request({ gw_edge_cloudflare_lan = "0", uri = "/.well-known/acme-challenge/token", realip_remote_addr = "66.133.109.36" })
check("an ACME challenge: let through", exited == nil and #logged == 0)

request({ gw_edge_cloudflare_lan = "0", uri = "/custom_403.html", realip_remote_addr = "35.215.39.44" }, true)
check("an internal redirect: still refused", exited == 403)
check("an internal redirect: not recorded twice", #logged == 0)

request({ uri = "/", realip_remote_addr = "35.215.39.44" })
check("no geo answer at all: refused", exited == 403)

package.loaded["waf"] = { log_threat = function() error("API down") end }
request({ gw_edge_cloudflare_lan = "0", uri = "/", realip_remote_addr = "35.215.39.44" })
check("a failing threat log still refuses", exited == 403)

if failures > 0 then
    print(failures .. " failed")
    os.exit(1)
end
print("all passed")
