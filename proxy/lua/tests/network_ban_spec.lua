-- Unit tests for banned networks (ASNs) in init.lua, and geoip.lua naming its database.
-- CI runs every *_spec.lua in the proxy image (the "Lua specs" step in .github/workflows/ci.yml).
-- resty.maxminddb is replaced by a stub, so no real database is needed; the ASN file
-- only has to exist. Run under OpenResty's `resty`:
--
--   mkdir -p /tmp/geoip && touch /tmp/geoip/dbip-asn-lite.mmdb /tmp/geoip/GeoLite2-Country.mmdb
--   docker run --rm -v "$PWD/proxy/lua:/lua:ro" -v /tmp/geoip:/data/geoip:ro openresty/openresty:alpine \
--     resty --shdict 'config_cache 1m' /lua/tests/network_ban_spec.lua

local inits, lookups, profiles, registered = 0, 0, {}, {}
local ANSWERS = {
    ["34.34.226.27"] = { autonomous_system_number = 396982, autonomous_system_organization = "Google Cloud" },
    ["8.8.8.8"] = { autonomous_system_number = 15169, autonomous_system_organization = "Google LLC" },
}
package.loaded["resty.maxminddb"] = {
    init = function(p)
        if type(p) == "table" and p.asn then inits = inits + 1 end  -- counts ASN opens only
        for name in pairs(p) do
            profiles[#profiles + 1] = name
            registered[name] = true
        end
        return true
    end,
    lookup = function(ip, _, profile)
        lookups = lookups + 1
        profiles[#profiles + 1] = profile
        -- like the real module: a profile nobody opened is an error
        if not registered[profile] then return nil, "profile not found: " .. tostring(profile) end
        if profile == "country" then return { country = { iso_code = "NZ", names = { en = "New Zealand" } } } end
        return ANSWERS[ip], ANSWERS[ip] and nil or "not found"
    end,
}

package.path = "/lua/?.lua;" .. package.path
local init = require "init"
profiles = {}  -- forget the country database init opens when it loads
local cjson = require "cjson.safe"

local failures = 0
local function check(name, cond)
    if cond then
        print("ok   - " .. name)
    else
        failures = failures + 1
        print("FAIL - " .. name)
    end
end

local cache = ngx.shared.config_cache
local function store(asns, db_version, ver)
    cache:set("banned_asns", cjson.encode({ asns = asns, db_version = db_version }))
    cache:set("banned_asns_ver", ver)
end

check("nothing loaded: not banned", not init.is_network_banned("34.34.226.27"))
check("nothing loaded: the database isn't opened", inits == 0)

store({}, "v1", 1)
check("an empty list: not banned", not init.is_network_banned("34.34.226.27"))
check("an empty list: the database isn't opened", inits == 0)

store({ 396982 }, "v1", 2)
local banned, asn = init.is_network_banned("34.34.226.27")
check("an address on a banned network is banned", banned == true and asn == 396982)
check("the database is opened once, as the 'asn' profile", inits == 1 and profiles[1] == "asn")
check("lookups name the 'asn' profile", profiles[2] == "asn")
check("an address on another network isn't", not init.is_network_banned("8.8.8.8"))
check("an unknown address isn't", not init.is_network_banned("203.0.113.9"))
check("no address isn't", not init.is_network_banned(nil))

local before = lookups
init.is_network_banned("34.34.226.27")
init.is_network_banned("203.0.113.9")
check("answers are cached, unknown ones too", lookups == before)

store({ 15169 }, "v1", 3)
check("a new list takes over: the old network is let through", not init.is_network_banned("34.34.226.27"))
check("a new list takes over: the new one is banned", init.is_network_banned("8.8.8.8"))
check("the same database isn't reopened", inits == 1)

store({ 15169 }, "v2", 4)
check("a newer database is reopened", init.is_network_banned("8.8.8.8") and inits == 2)

store({ 15169 }, nil, 5)
check("an open database is kept when the API stops reporting one", init.is_network_banned("8.8.8.8") and inits == 2)

-- geoip.lua must name its profile now that two share the module, and init must open it
-- under that name whatever the file is called.
check("the country database is opened as the 'country' profile", init.try_init_geoip() and registered.country == true)
local geoip = require "geoip"
profiles = {}
local geo = geoip.lookup("203.0.113.9")
check("country lookups name the 'country' profile", profiles[1] == "country" and geo and geo.country_code == "NZ")

if failures > 0 then
    print(failures .. " failed")
    os.exit(1)
end
print("all passed")
