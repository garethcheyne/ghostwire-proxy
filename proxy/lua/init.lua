-- Ghostwire Proxy - Lua Initialization
-- This file is loaded once when OpenResty starts (init_by_lua)

local _M = {}
local cjson = require "cjson.safe"

-- Version
_M.version = "1.0.1"

-- Shared dictionaries for cross-worker data
local waf_cache = ngx.shared.waf_cache
local config_cache = ngx.shared.config_cache
local threat_cache = ngx.shared.threat_cache

-- Configuration
_M.config = {
    api_url = os.getenv("API_URL") or "http://ghostwire-proxy-api:8000",
    internal_auth_token = os.getenv("INTERNAL_AUTH_TOKEN") or "",
    waf_enabled = true,
    rate_limit_enabled = true,
    geoip_enabled = false,
    traffic_logging_enabled = true,
    rule_reload_interval = 60,  -- seconds between rule reloads from DB
}

-- ============================================================================
-- GeoIP Database Initialization
-- ============================================================================

-- Throttle lazy retries so we don't stat the filesystem on every request when
-- the database has not yet been downloaded by the API container.
local geoip_last_attempt = 0
local GEOIP_RETRY_INTERVAL = 60  -- seconds

local function init_geoip()
    local ok, geo = pcall(require, "resty.maxminddb")
    if not ok then
        ngx.log(ngx.WARN, "MaxMindDB module not available: ", geo)
        return false
    end

    local geoip_path = "/data/geoip/GeoLite2-Country.mmdb"
    local file = io.open(geoip_path, "r")
    if not file then
        -- Logged at INFO since the API container downloads this asynchronously
        -- on first start; nginx will lazily pick it up via try_init_geoip().
        ngx.log(ngx.INFO, "GeoIP database not found (will retry): ", geoip_path)
        return false
    end
    file:close()

    -- Named explicitly: the module shares one table between this and the "asn" profile, and
    -- init() reports a file it can't open as (nil, err), not by raising.
    local init_ok, ready, err = pcall(geo.init, { country = geoip_path })
    if not init_ok or not ready then
        ngx.log(ngx.WARN, "GeoIP init failed: ", tostring(err or ready or "unknown error"))
        return false
    end

    _M.geoip_db = geo
    _M.config.geoip_enabled = true
    ngx.log(ngx.INFO, "GeoIP database loaded: ", geoip_path)
    return true
end

--- Lazily attempt to load the GeoIP database if it was not present at nginx
-- startup. Throttled to one attempt per GEOIP_RETRY_INTERVAL seconds.
-- Returns true if the database is now available.
function _M.try_init_geoip()
    if _M.geoip_db then
        return true
    end
    local now = ngx.time()
    if now - geoip_last_attempt < GEOIP_RETRY_INTERVAL then
        return false
    end
    geoip_last_attempt = now
    return init_geoip()
end

-- ============================================================================
-- WAF Rules
-- All WAF rules are stored in the database and managed via the UI.
-- See /dashboard/waf. Rules are seeded by Alembic migration on first install
-- so the WAF page is never empty out of the box.
-- ============================================================================

-- ============================================================================
-- Rule Loading from Backend API
-- ============================================================================

--- Fetch WAF rules from the backend API and store in shared dict.
-- Called from worker init timer. Returns true on success.
function _M.load_waf_rules()
    local http = require "resty.http"
    local httpc = http.new()
    httpc:set_timeout(5000)

    local url = _M.config.api_url .. "/api/internal/waf/rules"
    local res, err = httpc:request_uri(url, {
        method = "GET",
        headers = {
            ["Content-Type"] = "application/json",
            ["X-Internal-Auth"] = _M.config.internal_auth_token,
        },
    })

    if not res then
        ngx.log(ngx.ERR, "Failed to fetch WAF rules from API: ", err)
        return false
    end

    if res.status ~= 200 then
        ngx.log(ngx.ERR, "WAF rules API returned status: ", res.status)
        return false
    end

    local ok, rules = pcall(cjson.decode, res.body)
    if not ok or not rules then
        ngx.log(ngx.ERR, "Failed to decode WAF rules JSON: ", tostring(rules))
        return false
    end

    -- Store rules in shared dict as JSON
    local ok, store_err = waf_cache:set("waf_rules", res.body, _M.config.rule_reload_interval * 2)
    if not ok then
        ngx.log(ngx.ERR, "Failed to store WAF rules in shared dict: ", store_err)
        return false
    end

    ngx.log(ngx.INFO, "Loaded ", #rules, " WAF rules from database")
    return true
end

--- Fetch blocked IPs from the backend API and store in shared dict.
function _M.load_blocked_ips()
    local http = require "resty.http"
    local httpc = http.new()
    httpc:set_timeout(5000)

    local url = _M.config.api_url .. "/api/internal/blocked-ips"
    local res, err = httpc:request_uri(url, {
        method = "GET",
        headers = {
            ["Content-Type"] = "application/json",
            ["X-Internal-Auth"] = _M.config.internal_auth_token,
        },
    })

    if not res then
        ngx.log(ngx.ERR, "Failed to fetch blocked IPs: ", err)
        return false
    end

    if res.status == 200 then
        threat_cache:set("blocked_ips", res.body, _M.config.rule_reload_interval * 2)
        -- Bumped on every load so is_blocked() knows to rebuild its per-worker set
        -- without pulling (and re-hashing) the whole JSON on every request.
        threat_cache:set("blocked_ips_ver", ngx.now(), _M.config.rule_reload_interval * 2)
        local ips = cjson.decode(res.body)
        ngx.log(ngx.INFO, "Loaded ", ips and #ips or 0, " blocked IPs from database")
        return true
    end

    return false
end

--- Fetch GeoIP rules from the backend API and store in shared dict.
function _M.load_geoip_rules()
    local http = require "resty.http"
    local httpc = http.new()
    httpc:set_timeout(5000)

    local url = _M.config.api_url .. "/api/internal/geoip/rules"
    local res, err = httpc:request_uri(url, {
        method = "GET",
        headers = {
            ["Content-Type"] = "application/json",
            ["X-Internal-Auth"] = _M.config.internal_auth_token,
        },
    })

    if not res then
        ngx.log(ngx.ERR, "Failed to fetch GeoIP rules: ", err)
        return false
    end

    if res.status == 200 then
        config_cache:set("geoip_rules", res.body, _M.config.rule_reload_interval * 2)
        local rules = cjson.decode(res.body)
        ngx.log(ngx.INFO, "Loaded ", rules and #rules or 0, " GeoIP rules from database")
        return true
    end

    return false
end

--- Fetch rate limit rules from the backend API and store in shared dict.
function _M.load_rate_limit_rules()
    local http = require "resty.http"
    local httpc = http.new()
    httpc:set_timeout(5000)

    local url = _M.config.api_url .. "/api/internal/rate-limits"
    local res, err = httpc:request_uri(url, {
        method = "GET",
        headers = {
            ["Content-Type"] = "application/json",
            ["X-Internal-Auth"] = _M.config.internal_auth_token,
        },
    })

    if not res then
        ngx.log(ngx.ERR, "Failed to fetch rate limit rules: ", err)
        return false
    end

    if res.status == 200 then
        config_cache:set("rate_limit_rules", res.body, _M.config.rule_reload_interval * 2)
        local rules = cjson.decode(res.body)
        ngx.log(ngx.INFO, "Loaded ", rules and #rules or 0, " rate limit rules from database")
        return true
    end

    return false
end

--- Fetch trusted IPs from the backend API and store in shared dict.
function _M.load_trusted_ips()
    local http = require "resty.http"
    local httpc = http.new()
    httpc:set_timeout(5000)

    local url = _M.config.api_url .. "/api/internal/trusted-ips"
    local res, err = httpc:request_uri(url, {
        method = "GET",
        headers = {
            ["Content-Type"] = "application/json",
            ["X-Internal-Auth"] = _M.config.internal_auth_token,
        },
    })

    if not res then
        ngx.log(ngx.ERR, "Failed to fetch trusted IPs: ", err)
        return false
    end

    if res.status == 200 then
        config_cache:set("trusted_ips", res.body, _M.config.rule_reload_interval * 2)
        local ips = cjson.decode(res.body)
        ngx.log(ngx.INFO, "Loaded ", ips and #ips or 0, " trusted IPs from database")
        return true
    end

    return false
end

--- Fetch the LAN gateway addresses (NAT loopback, enhancement 15) and store in shared dict.
function _M.load_lan_gateways()
    local http = require "resty.http"
    local httpc = http.new()
    httpc:set_timeout(5000)

    local url = _M.config.api_url .. "/api/internal/lan-gateways"
    local res, err = httpc:request_uri(url, {
        method = "GET",
        headers = {
            ["Content-Type"] = "application/json",
            ["X-Internal-Auth"] = _M.config.internal_auth_token,
        },
    })

    if not res then
        ngx.log(ngx.ERR, "Failed to fetch LAN gateways: ", err)
        return false
    end

    if res.status == 200 then
        config_cache:set("lan_gateways", res.body, _M.config.rule_reload_interval * 2)
        local ips = cjson.decode(res.body)
        ngx.log(ngx.INFO, "Loaded ", ips and #ips or 0, " LAN gateway addresses from database")
        return true
    end

    return false
end

--- Fetch honeypot traps from the backend API and store in shared dict.
function _M.load_honeypot_traps()
    local http = require "resty.http"
    local httpc = http.new()
    httpc:set_timeout(5000)

    local url = _M.config.api_url .. "/api/internal/honeypot/traps"
    local res, err = httpc:request_uri(url, {
        method = "GET",
        headers = {
            ["Content-Type"] = "application/json",
            ["X-Internal-Auth"] = _M.config.internal_auth_token,
        },
    })

    if not res then
        ngx.log(ngx.ERR, "Failed to fetch honeypot traps: ", err)
        return false
    end

    if res.status == 200 then
        config_cache:set("honeypot_traps", res.body, _M.config.rule_reload_interval * 2)
        local traps = cjson.decode(res.body)
        ngx.log(ngx.INFO, "Loaded ", traps and #traps or 0, " honeypot traps from database")
        return true
    end

    return false
end

--- Fetch agent-detection config + honeytokens from the backend API and cache them.
function _M.load_agent_detect_config()
    local http = require "resty.http"
    local httpc = http.new()
    httpc:set_timeout(5000)

    local url = _M.config.api_url .. "/api/internal/agent-detect/config"
    local res, err = httpc:request_uri(url, {
        method = "GET",
        headers = {
            ["Content-Type"] = "application/json",
            ["X-Internal-Auth"] = _M.config.internal_auth_token,
        },
    })

    if not res then
        ngx.log(ngx.ERR, "Failed to fetch agent-detect config: ", err)
        return false
    end

    if res.status == 200 then
        local ok, parsed = pcall(cjson.decode, res.body)
        if not ok or not parsed then
            ngx.log(ngx.ERR, "Failed to decode agent-detect config JSON")
            return false
        end
        -- Store config and honeytokens separately so the getters stay cheap.
        config_cache:set("agent_detect_config", cjson.encode(parsed.config or {}), _M.config.rule_reload_interval * 2)
        config_cache:set("agent_honeytokens", cjson.encode(parsed.honeytokens or {}), _M.config.rule_reload_interval * 2)
        return true
    end

    return false
end

--- Load all rules from the backend API. Called by worker timer.
function _M.reload_all_rules()
    _M.load_waf_rules()
    _M.load_blocked_ips()
    _M.load_banned_networks()
    _M.load_geoip_rules()
    _M.load_rate_limit_rules()
    _M.load_trusted_ips()
    _M.load_lan_gateways()
    _M.load_honeypot_traps()
    _M.load_agent_detect_config()
end

--- Does a host-scoped rule apply to the current request?
---
--- The API serialises a global rule's proxy_host_id as JSON null, and cjson
--- decodes null to cjson.null -- a sentinel userdata, NOT Lua nil. So the
--- obvious `rule.proxy_host_id == nil` test is false for every global rule,
--- which silently skipped all of them: the WAF, GeoIP rules, rate limits and
--- honeypot traps each evaluated nothing at all while appearing configured.
--- Always route host-scope checks through here.
function _M.rule_applies_to_host(rule_host_id, current_host_id)
    if rule_host_id == nil or rule_host_id == cjson.null or rule_host_id == "" then
        return true  -- global rule: applies everywhere
    end
    return rule_host_id == current_host_id
end

--- Is this a global (all-hosts) rule?
function _M.is_global_rule(rule_host_id)
    return rule_host_id == nil or rule_host_id == cjson.null or rule_host_id == ""
end

--- Get WAF rules from shared dict (returns parsed table or nil).
function _M.get_waf_rules()
    local json = waf_cache and waf_cache:get("waf_rules")
    if json then
        local ok, rules = pcall(cjson.decode, json)
        if ok then return rules end
        ngx.log(ngx.ERR, "Failed to decode cached WAF rules JSON")
    end
    return nil
end

--- Whether an IP is on the blocklist (temp/perm blocks and firewall bans, auto-ban
--- included). A per-worker set, rebuilt only when load_blocked_ips() stores a new
--- list, so the check is one hash lookup however long the list grows. Checked on
--- every host by agent_detect.access(), not only where the WAF is switched on.
local blocked_ver, blocked_set = nil, {}
function _M.is_blocked(ip)
    if not ip or not threat_cache then return false end
    local ver = threat_cache:get("blocked_ips_ver")
    if ver == nil then
        -- Nothing loaded (or it expired with the API down): nothing to enforce.
        blocked_ver, blocked_set = nil, {}
        return false
    end
    if ver ~= blocked_ver then
        local set = {}
        local json = threat_cache:get("blocked_ips")
        local ok, list = pcall(cjson.decode, json or "[]")
        if ok and type(list) == "table" then
            for _, entry in ipairs(list) do
                if type(entry) == "table" and entry.ip then set[entry.ip] = true end
            end
        end
        blocked_ver, blocked_set = ver, set
    end
    return blocked_set[ip] == true
end

-- ============================================================================
-- Banned networks (ASNs): the API's network_bans, enforced by agent_detect.access()
-- ============================================================================

--- Fetch the banned networks: {"asns": [15169, ...], "db_version": "<when the ASN
--- database last changed>"}. Stored with a version stamp, like the blocked IPs.
function _M.load_banned_networks()
    local http = require "resty.http"
    local httpc = http.new()
    httpc:set_timeout(5000)

    local res, err = httpc:request_uri(_M.config.api_url .. "/api/internal/banned-asns", {
        method = "GET",
        headers = {
            ["Content-Type"] = "application/json",
            ["X-Internal-Auth"] = _M.config.internal_auth_token,
        },
    })
    if not res then
        ngx.log(ngx.ERR, "Failed to fetch banned networks: ", err)
        return false
    end
    if res.status == 200 then
        config_cache:set("banned_asns", res.body, _M.config.rule_reload_interval * 2)
        config_cache:set("banned_asns_ver", ngx.now(), _M.config.rule_reload_interval * 2)
        return true
    end
    return false
end

-- Per worker: the banned set (rebuilt only when a new list is stored) and the ASN
-- database, opened once and reopened when the API reports a newer file (monthly).
local ASN_DB_PATH = "/data/geoip/dbip-asn-lite.mmdb"
local ASN_RETRY_INTERVAL = 60  -- seconds between attempts while the file is missing
local NO_BANS = {}  -- shared, so a missing list costs no table per request
local banned_net_ver, banned_net_set, banned_net_db = nil, NO_BANS, nil
local asn_open_ver, asn_ready, asn_last_attempt = nil, false, 0
local asn_lru = nil

local function banned_networks()
    local ver = config_cache and config_cache:get("banned_asns_ver")
    if ver == nil then
        -- Nothing loaded (or it expired with the API down): nothing to enforce.
        banned_net_ver, banned_net_set, banned_net_db = nil, NO_BANS, nil
        return NO_BANS, nil
    end
    if ver ~= banned_net_ver then
        local set, db_version = {}, nil
        local ok, data = pcall(cjson.decode, config_cache:get("banned_asns") or "{}")
        if ok and type(data) == "table" then
            if type(data.asns) == "table" then
                for _, asn in ipairs(data.asns) do
                    local n = tonumber(asn)
                    if n then set[n] = true end
                end
            end
            if type(data.db_version) == "string" then db_version = data.db_version end
        end
        banned_net_ver, banned_net_set, banned_net_db = ver, set, db_version
    end
    return banned_net_set, banned_net_db
end

-- Opens the ASN database as the "asn" profile of resty.maxminddb, beside the country
-- one ("country"; geoip.lua names its profile for that reason).
local function open_asn_db(version)
    if asn_ready and (version == asn_open_ver or version == nil) then
        -- Same file, or the API can't see one any more (deleted?): keep the one that's open.
        return true
    end
    local now = ngx.now()
    if not asn_ready and now - asn_last_attempt < ASN_RETRY_INTERVAL and version == asn_open_ver then
        return false
    end
    asn_last_attempt, asn_open_ver = now, version
    local ok, geo = pcall(require, "resty.maxminddb")
    if not ok then return false end
    local file = io.open(ASN_DB_PATH, "r")
    if not file then
        asn_ready = false
        return false
    end
    file:close()
    local init_ok, ready, err = pcall(geo.init, { asn = ASN_DB_PATH })
    if not init_ok or not ready then
        ngx.log(ngx.WARN, "ASN database init failed: ", tostring(err or ready))
        asn_ready = false
        return false
    end
    _M.asn_db = geo
    asn_ready = true
    asn_lru = nil  -- a new database: forget the old answers
    return true
end

--- The AS number announcing `ip`, or nil. Cached per worker for an hour.
function _M.asn_of(ip)
    if not ip or not _M.asn_db then return nil end
    if not asn_lru then
        local lrucache = require "resty.lrucache"
        asn_lru = lrucache.new(20000)
    end
    local cached = asn_lru:get(ip)
    if cached ~= nil then return cached or nil end
    local ok, record = pcall(_M.asn_db.lookup, ip, nil, "asn")
    local asn = ok and type(record) == "table" and tonumber(record.autonomous_system_number) or nil
    asn_lru:set(ip, asn or false, 3600)
    return asn
end

--- Is `ip` on a banned network? Returns (banned, asn). Costs one table check while no
--- network is banned; otherwise a cached database lookup.
function _M.is_network_banned(ip)
    local set, db_version = banned_networks()
    if not ip or next(set) == nil then return false, nil end
    if not open_asn_db(db_version) then return false, nil end
    local asn = _M.asn_of(ip)
    return asn ~= nil and set[asn] == true, asn
end

--- Get blocked IPs from shared dict.
function _M.get_blocked_ips()
    local json = threat_cache and threat_cache:get("blocked_ips")
    if json then
        local ok, ips = pcall(cjson.decode, json)
        if ok then return ips end
        ngx.log(ngx.ERR, "Failed to decode cached blocked IPs JSON")
    end
    return nil
end

--- Get GeoIP rules from shared dict.
function _M.get_geoip_rules()
    local json = config_cache and config_cache:get("geoip_rules")
    if json then
        local ok, rules = pcall(cjson.decode, json)
        if ok then return rules end
        ngx.log(ngx.ERR, "Failed to decode cached GeoIP rules JSON")
    end
    return nil
end

--- Get rate limit rules from shared dict.
function _M.get_rate_limit_rules()
    local json = config_cache and config_cache:get("rate_limit_rules")
    if json then
        local ok, rules = pcall(cjson.decode, json)
        if ok then return rules end
        ngx.log(ngx.ERR, "Failed to decode cached rate limit rules JSON")
    end
    return nil
end

--- Get trusted IPs from shared dict.
function _M.get_trusted_ips()
    local json = config_cache and config_cache:get("trusted_ips")
    if json then
        local ok, ips = pcall(cjson.decode, json)
        if ok then return ips end
        ngx.log(ngx.ERR, "Failed to decode cached trusted IPs JSON")
    end
    return nil
end

--- Get the LAN gateway addresses (IPs and CIDRs) from shared dict.
function _M.get_lan_gateways()
    local json = config_cache and config_cache:get("lan_gateways")
    if json then
        local ok, ips = pcall(cjson.decode, json)
        if ok then return ips end
        ngx.log(ngx.ERR, "Failed to decode cached LAN gateways JSON")
    end
    return nil
end

--- Get honeypot traps from shared dict.
function _M.get_honeypot_traps()
    local json = config_cache and config_cache:get("honeypot_traps")
    if json then
        local ok, traps = pcall(cjson.decode, json)
        if ok then return traps end
        ngx.log(ngx.ERR, "Failed to decode cached honeypot traps JSON")
    end
    return nil
end

--- Get the agent-detection config (agentdef_* settings) from shared dict.
function _M.get_agent_detect_config()
    local json = config_cache and config_cache:get("agent_detect_config")
    if json then
        local ok, cfg = pcall(cjson.decode, json)
        if ok then return cfg end
        ngx.log(ngx.ERR, "Failed to decode cached agent-detect config JSON")
    end
    return nil
end

--- Get the active honeytokens (an array of strings) from shared dict.
function _M.get_agent_honeytokens()
    local json = config_cache and config_cache:get("agent_honeytokens")
    if json then
        local ok, tokens = pcall(cjson.decode, json)
        if ok then return tokens end
        ngx.log(ngx.ERR, "Failed to decode cached honeytokens JSON")
    end
    return nil
end

--- Get the real client IP.
---
--- This deliberately reads ONLY ngx.var.remote_addr, and must stay that way.
---
--- nginx's real_ip module has already rewritten remote_addr to the true client
--- address -- but only when the request genuinely arrived from a proxy listed in
--- set_real_ip_from (Cloudflare's ranges, Imperva's, the Docker network, and
--- whatever each host's cdn_provider adds). That validation is the entire point
--- of the module.
---
--- Reading CF-Connecting-IP / X-Forwarded-For / X-Real-IP here instead would
--- trust request headers that any visitor can set. That let a client pick their
--- own source address, and with it: evade IP blocklists by rotating the header,
--- bypass GeoIP country rules, dodge rate limits, poison the traffic log and
--- threat attribution with an innocent third party's IP, and -- by naming any
--- entry in the trusted-IP list -- skip the WAF, rate limiter and traffic
--- logging altogether (see the is_trusted_ip callers in waf.lua, rate_limit.lua
--- and traffic_logger.lua).
---
--- If a host sits behind a CDN, teach nginx about it via that host's
--- cdn_provider setting so real_ip resolves it. Do not re-derive it here.
function _M.get_client_ip()
    return ngx.var.remote_addr
end

--- Expand an IPv6 address string (with optional "::" compression) into 8
--- 16-bit hextets, or nil if it doesn't parse.
local function ipv6_to_hextets(addr)
    if addr:find("::", 1, true) then
        local left, right = addr:match("^(.-)::(.*)$")
        if not left then return nil end
        local left_parts, right_parts = {}, {}
        if left ~= "" then
            for part in left:gmatch("[^:]+") do
                local n = tonumber(part, 16)
                if not n then return nil end
                left_parts[#left_parts + 1] = n
            end
        end
        if right ~= "" then
            for part in right:gmatch("[^:]+") do
                local n = tonumber(part, 16)
                if not n then return nil end
                right_parts[#right_parts + 1] = n
            end
        end
        local missing = 8 - #left_parts - #right_parts
        if missing < 0 then return nil end
        local hextets = {}
        for _, v in ipairs(left_parts) do hextets[#hextets + 1] = v end
        for _ = 1, missing do hextets[#hextets + 1] = 0 end
        for _, v in ipairs(right_parts) do hextets[#hextets + 1] = v end
        if #hextets ~= 8 then return nil end
        return hextets
    else
        local hextets = {}
        for part in addr:gmatch("[^:]+") do
            local n = tonumber(part, 16)
            if not n then return nil end
            hextets[#hextets + 1] = n
        end
        if #hextets ~= 8 then return nil end
        return hextets
    end
end

local function band16(a, b)
    local result, bitval = 0, 1
    while a > 0 and b > 0 do
        if a % 2 == 1 and b % 2 == 1 then result = result + bitval end
        bitval = bitval * 2
        a = math.floor(a / 2)
        b = math.floor(b / 2)
    end
    return result
end

--- Is `ip` (IPv6) within `cidr_ip`/`mask_bits`? Compares whole hextets up to
--- mask_bits, then masks the one hextet the boundary falls inside (Lua/LuaJIT
--- numbers can't hold 128 bits, so this is done 16 bits at a time rather than
--- as one big integer, same idea as the IPv4 path below just chunked).
local function ipv6_in_cidr(ip, cidr_ip, mask_bits)
    local ip_hex = ipv6_to_hextets(ip)
    local cidr_hex = ipv6_to_hextets(cidr_ip)
    if not ip_hex or not cidr_hex then return false end

    local full_groups = math.floor(mask_bits / 16)
    local remaining_bits = mask_bits % 16

    for i = 1, full_groups do
        if ip_hex[i] ~= cidr_hex[i] then return false end
    end

    if remaining_bits > 0 and full_groups < 8 then
        local shift = 16 - remaining_bits
        local mask = math.floor(65535 / (2 ^ shift)) * (2 ^ shift)
        if band16(ip_hex[full_groups + 1], mask) ~= band16(cidr_hex[full_groups + 1], mask) then
            return false
        end
    end

    return true
end

--- Is `ip` one of the entries in `list`, or inside one of its CIDR ranges?
--- Supports exact IP match (v4 and v6) and CIDR notation (v4 and v6).
function _M.ip_in_list(ip, list)
    if not ip or type(list) ~= "table" or #list == 0 then
        return false
    end
    for _, entry in ipairs(list) do
        if type(entry) ~= "string" then goto continue end
        if entry == ip then
            return true
        end
        -- CIDR match
        if string.find(entry, "/", 1, true) then
            local ok, cidr_match = pcall(function()
                if string.find(entry, ":", 1, true) then
                    -- IPv6 CIDR, e.g. 2001:db8::/32
                    local cidr_ip, cidr_bits = entry:match("^(.+)/(%d+)$")
                    if not cidr_ip or not cidr_bits then return false end
                    return ipv6_in_cidr(ip, cidr_ip, tonumber(cidr_bits))
                end

                -- IPv4 CIDR, e.g. 10.0.0.0/8
                local cidr_ip, cidr_bits = entry:match("^([%d%.]+)/(%d+)$")
                if not cidr_ip or not cidr_bits then return false end
                cidr_bits = tonumber(cidr_bits)
                local function ip_to_int(addr)
                    local o1, o2, o3, o4 = addr:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
                    if not o1 then return nil end
                    return o1 * 16777216 + o2 * 65536 + o3 * 256 + o4
                end
                local ip_int = ip_to_int(ip)
                local cidr_int = ip_to_int(cidr_ip)
                if not ip_int or not cidr_int then return false end
                local mask = math.floor(2^32 - 2^(32 - cidr_bits))
                local function band(a, b)
                    local result = 0
                    local bitval = 1
                    while a > 0 and b > 0 do
                        if a % 2 == 1 and b % 2 == 1 then result = result + bitval end
                        bitval = bitval * 2
                        a = math.floor(a / 2)
                        b = math.floor(b / 2)
                    end
                    return result
                end
                return band(ip_int, mask) == band(cidr_int, mask)
            end)
            if ok and cidr_match then return true end
        end
        ::continue::
    end
    return false
end

--- Check if an IP is in the trusted IPs list. Trusted IPs skip the WAF, rate limiting,
--- agent detection and traffic logging.
function _M.is_trusted_ip(ip)
    return _M.ip_in_list(ip, _M.get_trusted_ips())
end

--- Is this a LAN gateway address (enhancement 15)? LAN devices that use a public
--- hostname come back in through the router's NAT loopback as its address, so this is
--- the whole LAN: it skips the WAF, rate limiting and agent detection, but unlike a
--- trusted IP it is still logged (the API labels it internal).
function _M.is_lan_gateway(ip)
    return _M.ip_in_list(ip, _M.get_lan_gateways())
end

-- ============================================================================
-- Startup Initialization (runs in init_by_lua phase)
-- ============================================================================

init_geoip()

ngx.log(ngx.INFO, "Ghostwire Proxy initialized v", _M.version,
    " (rules loaded by workers via timer)")

return _M
