-- Ghostwire Proxy - Origin lock
--
-- A host locked to its CDN refuses every connection that doesn't come from the
-- CDN's edge, so nobody can reach it by going straight to this server's IP.
-- Generated into the host's server block (openresty_service._generate_origin_lock):
--
--   rewrite_by_lua_block { require('origin_lock').check('gw_edge_cloudflare_lan', 'cloudflare') }
--
-- The variable comes from a geo block in _edge_origins.conf keyed on
-- $realip_remote_addr: the address that actually connected, which a client can't
-- set with a header. A refused request is recorded as a threat event, so an address
-- that keeps trying is scored and banned like any other attacker.

local _M = {}

-- Let's Encrypt's HTTP-01 check, which a CDN passes through; a direct one is harmless.
local ACME_PREFIX = "/.well-known/acme-challenge/"

local LABELS = {
    cloudflare = "Cloudflare",
}

local function record(provider, connected_from)
    local ok, waf = pcall(require, "waf")
    if not ok or not waf then
        return
    end
    pcall(waf.log_threat, {
        category = "origin_bypass",
        -- low (10 points): a scanner trying a few paths is temp-blocked, a single
        -- request from a stale DNS cache only warns.
        severity = "low",
        rule_name = "Origin lock: bypassed " .. (LABELS[provider] or provider),
        matched = "connected directly from " .. tostring(connected_from),
    })
end

function _M.check(var_name, provider)
    if ngx.var[var_name] == "1" then
        return
    end
    local uri = ngx.var.uri or ""
    if uri:sub(1, #ACME_PREFIX) == ACME_PREFIX then
        return
    end
    -- An internal redirect (error_page, try_files) runs the rewrite phase again and
    -- is refused again, so a custom 403 page can't proxy the request on; it was
    -- recorded the first time.
    if not ngx.req.is_internal() then
        record(provider, ngx.var.realip_remote_addr)
    end
    return ngx.exit(ngx.HTTP_FORBIDDEN)
end

return _M
