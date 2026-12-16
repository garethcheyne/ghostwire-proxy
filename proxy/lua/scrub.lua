-- Ghostwire Proxy - response scrubbing
--
-- Keeps the proxy from naming its stack. nginx's own error and redirect pages
-- (the ones it writes itself: 400 for a malformed request, 404/405, 502/504
-- when a backend is down, a bare `return 301`) end in "<hr><center>openresty</center>",
-- which tells anyone probing which server, and so which bugs, to try. The Server
-- header goes in nginx.conf (more_clear_headers); this replaces those bodies.
--
-- Wired at http level (header_filter_by_lua / body_filter_by_lua), so every server
-- block inherits it. It only touches responses nginx generated itself: anything a
-- backend sent, and pages our own Lua writes (block page, honeypot, decoys), pass
-- through untouched, because the body is only swapped when it carries nginx's
-- footer.

local _M = {}

local MARKER = "<hr><center>openresty"

local REASONS = {
    [300] = "Multiple Choices", [301] = "Moved Permanently", [302] = "Found",
    [303] = "See Other", [307] = "Temporary Redirect", [308] = "Permanent Redirect",
    [400] = "Bad Request", [401] = "Unauthorized", [402] = "Payment Required",
    [403] = "Forbidden", [404] = "Not Found", [405] = "Method Not Allowed",
    [406] = "Not Acceptable", [408] = "Request Timeout", [409] = "Conflict",
    [410] = "Gone", [411] = "Length Required", [412] = "Precondition Failed",
    [413] = "Content Too Large", [414] = "URI Too Long", [415] = "Unsupported Media Type",
    [416] = "Range Not Satisfiable", [421] = "Misdirected Request", [429] = "Too Many Requests",
    [494] = "Bad Request", [495] = "Bad Request", [496] = "Bad Request", [497] = "Bad Request",
    [500] = "Internal Server Error", [501] = "Not Implemented", [502] = "Bad Gateway",
    [503] = "Service Unavailable", [504] = "Gateway Timeout", [505] = "HTTP Version Not Supported",
    [507] = "Insufficient Storage",
}

--- The neutral page that replaces nginx's: no server name, nothing nginx-shaped.
function _M.page(status)
    local reason = REASONS[status] or "Error"
    return "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>" .. status .. " " .. reason
        .. "</title></head><body><h1>" .. reason .. "</h1></body></html>\n"
end

--- Whether a body is one of nginx's built-in pages.
function _M.is_builtin(body)
    return body ~= nil and body:find(MARKER, 1, true) ~= nil
end

--- header_filter: only a response nginx produced itself can carry the built-in
--- page, so only those are looked at in the body filter: no backend answered it,
--- or it is a 5xx (when nginx can't reach the backend it still records an
--- upstream status, 502/504, and writes the page itself). A backend's own 3xx/4xx
--- is left alone. The length of a swapped page changes, so Content-Length goes
--- (nginx then sends it chunked).
function _M.header()
    local status = ngx.status
    if status < 300 then
        return
    end
    local upstream = ngx.var.upstream_status
    if upstream ~= nil and upstream ~= "" and status < 500 then
        return
    end
    ngx.ctx.gw_scrub = true
    ngx.header.content_length = nil
end

--- body_filter: swap nginx's page for the neutral one, whole, on the first chunk
--- that carries it; drop the rest of that page.
function _M.body()
    local ctx = ngx.ctx
    if not ctx.gw_scrub then
        return
    end
    if ctx.gw_swapped then
        ngx.arg[1] = ""
        return
    end
    local chunk = ngx.arg[1]
    if _M.is_builtin(chunk) then
        ngx.arg[1] = _M.page(ngx.status)
        ctx.gw_swapped = true
    end
end

return _M
