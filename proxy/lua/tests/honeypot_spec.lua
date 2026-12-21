-- Unit tests for honeypot.check: trusted IPs and the LAN gateway never trip a trap, and a
-- trap without a custom body (JSON null) serves its fake page, not "null".
-- CI runs every *_spec.lua in the proxy image (the "Lua specs" step in .github/workflows/ci.yml).
-- init (lists and traps), geoip, block_page and the request (ngx.var, ngx.say, ngx.exit,
-- ngx.timer) are stubbed. Run:
--
--   docker run --rm -v "$PWD/proxy/lua:/lua:ro" openresty/openresty:alpine resty /lua/tests/honeypot_spec.lua

local cjson = require "cjson.safe"
local trusted, gateways = {}, {}
local traps = {
    -- As /api/internal/honeypot/traps sends them: empty columns are JSON null.
    { id = "t1", path = "/.env", trap_type = "generic", severity = "critical", response_code = 200,
      response_body = cjson.null, proxy_host_id = cjson.null },
    { id = "t2", path = "/wp-login.php", trap_type = "wordpress", severity = "high", response_code = cjson.null,
      response_body = cjson.null },
    { id = "t3", path = "/custom", trap_type = "generic", severity = "high", response_code = 401,
      response_body = "nope" },
}
package.loaded["init"] = {
    config = { api_url = "http://api", internal_auth_token = "t" },
    get_honeypot_traps = function() return traps end,
    rule_applies_to_host = function() return true end,
    is_trusted_ip = function(ip) return trusted[ip] == true end,
    is_lan_gateway = function(ip) return gateways[ip] == true end,
}
package.loaded["geoip"] = { lookup = function() return nil end }
package.loaded["block_page"] = {}

package.path = "/lua/?.lua;" .. package.path
local honeypot = require "honeypot"

local failures = 0
local function check(name, cond)
    if cond then
        print("ok   - " .. name)
    else
        failures = failures + 1
        print("FAIL - " .. name)
    end
end

-- A stand-in ngx: outside a request, the real one refuses ngx.status and ngx.header.
local logged, served, body
ngx = setmetatable({
    timer = { at = function() logged = logged + 1 return true end },
    req = { get_headers = function() return {} end },
    say = function(text) served, body = true, text end,
    exit = function() end,
}, { __index = ngx })

local function hit(ip, uri)
    logged, served, body = 0, false, nil
    ngx.status = nil
    ngx.var = { uri = uri, request_method = "GET", host = "www.example.com", proxy_host_id = "" }
    ngx.header = {}
    return honeypot.check(ip)
end

check("a scanner on a trap path: trapped", hit("34.65.66.225", "/.env") == true)
check("a scanner on a trap path: logged and served the fake page", logged == 1 and served)
check("no custom body (null): the fake page, not \"null\"", type(body) == "string" and body:find("403", 1, true) ~= nil)
check("the trap's status code", ngx.status == 200)
hit("34.65.66.225", "/wp-login.php")
check("no custom body: the trap type's page", type(body) == "string" and body:find("Log In", 1, true) ~= nil)
check("no status code (null): 200", ngx.status == 200)
hit("34.65.66.225", "/custom")
check("a custom body and code are served as set", body == "nope" and ngx.status == 401)
check("an ordinary path: not trapped", hit("34.65.66.225", "/index.html") == false and logged == 0)

gateways["192.168.0.1"] = true
check("the LAN gateway on a trap path: not trapped", hit("192.168.0.1", "/.env") == false)
check("the LAN gateway: nothing logged, nothing served", logged == 0 and not served)

trusted["203.86.201.144"] = true
check("a trusted IP on a trap path: not trapped", hit("203.86.201.144", "/.env") == false and logged == 0)
check("others still are", hit("34.32.68.179", "/.env") == true and logged == 1)

if failures > 0 then
    print(failures .. " failure(s)")
    os.exit(1)
end
print("all passed")
