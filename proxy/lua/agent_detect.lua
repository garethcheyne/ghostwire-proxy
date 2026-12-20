-- Ghostwire Proxy - AI-Agent Detection & Active Deception
--
-- Sits on top of the honeypot. The honeypot catches dumb scanners by path; this answers
-- "is this request stream an autonomous AI pentest agent (ARTEX-class) probing us?" and,
-- when active deception is on, engages a confirmed agent so it stays longer and reveals
-- more. Detection and recording only -- nothing is executed on the client.
--
-- Two entry points, because the signals split across nginx phases:
--   _M.log()     -- log phase (status is known): update the per-IP sliding window,
--                   score it, and POST a full capture when the verdict reaches suspected.
--                   This is the recording path (IPs, headers, body, timing).
--   _M.access()  -- access phase (before proxy_pass), on every host: refuse a banned IP
--                   (bans, auto-ban included, are enforced here); then, if active deception
--                   is on and this IP is already confirmed, or it replays a planted
--                   honeytoken, engage it (tarpit + decoy carrying the IP's honeytokens)
--                   instead of proxying.
--
-- Auto-ban itself is decided by the API (agent_detection_service.maybe_autoban), which
-- adds the IP to the blocklist this module and the WAF enforce.
--
-- SCORING mirrors backend app/services/agent_detection_service.py. Keep the two in sync;
-- the tests in proxy/lua/tests/ and backend/tests/test_agent_detection.py guard against drift.

local _M = {}
local cjson = require "cjson.safe"
local init = require "init"

local agent_cache = ngx.shared.agent_cache

-- ── Tunables ────────────────────────────────────────────────────────────────────────────
local WINDOW_SECONDS = 60       -- sliding window for behavioural counters
local VERDICT_TTL = 3600        -- how long a confirmed/suspected verdict sticks to an IP
local PATHS_CAP = 400           -- bound the distinct-path set kept per IP
local FOURXX_PATHS = 100        -- distinct paths within the window for the enumeration signal
local FOURXX_COUNT = 50         -- 4xx responses within the window for the enumeration signal
local DIVERSITY_REQS = 20       -- minimum requests before UA-family diversity counts
local DIVERSITY_FAMS = 3        -- distinct UA tool families that trips the diversity signal
local TEMPO_REQS = 20           -- minimum requests before tempo counts
local TEMPO_MEAN_GAP = 1.5      -- mean seconds/request below which cadence looks machine-driven

-- ── Signal weights (MIRROR of WEIGHTS in agent_detection_service.py) ─────────────────────
local WEIGHTS = {
    honeytoken   = 100,
    ua_framework = 45,
    intent_id    = 45,
    high_4xx     = 30,
    ua_diversity = 30,
    machine_tempo = 20,
    swagger_probe = 25,
}
-- Deterministic ordering for reasons (strongest first), since Lua tables are unordered.
local WEIGHT_ORDER = {
    "honeytoken", "ua_framework", "intent_id", "high_4xx", "ua_diversity", "swagger_probe", "machine_tempo",
}

-- ── Pure scoring core (no ngx; unit-tested directly) ─────────────────────────────────────

--- score(signals) -> number, {reason,...}
-- signals is a table of booleans keyed by WEIGHTS keys.
function _M.score(signals)
    local total = 0
    local reasons = {}
    for _, name in ipairs(WEIGHT_ORDER) do
        if signals[name] then
            total = total + WEIGHTS[name]
            reasons[#reasons + 1] = name
        end
    end
    return total, reasons
end

--- verdict(score, suspect, confirm) -> "confirmed" | "suspected" | nil
function _M.verdict(score, suspect, confirm)
    if score >= confirm then return "confirmed" end
    if score >= suspect then return "suspected" end
    return nil
end

--- Classify a User-Agent into a coarse tool family, or nil if it looks like a browser.
-- Used both for the diversity signal and, loosely, to spot agent frameworks.
function _M.ua_family(ua)
    if not ua or ua == "" then return "none" end
    local l = ua:lower()
    if l:find("artex", 1, true) or l:find("norma/", 1, true)
        or l:find("cyberstrikeai", 1, true) or l:find("hexstrike", 1, true) then
        return "agent"
    end
    if l:find("curl/", 1, true) then return "curl" end
    if l:find("wget/", 1, true) then return "wget" end
    if l:find("python-requests", 1, true) or l:find("python-urllib", 1, true)
        or l:find("python/", 1, true) or l:find("aiohttp", 1, true) then return "python" end
    if l:find("go-http-client", 1, true) then return "go" end
    if l:find("node", 1, true) or l:find("axios", 1, true) or l:find("undici", 1, true) then return "node" end
    if l:find("aws-sdk", 1, true) or l:find("boto", 1, true) or l:find("okhttp", 1, true) then return "sdk" end
    if l:find("nmap", 1, true) then return "nmap" end
    if l:find("masscan", 1, true) or l:find("nuclei", 1, true) or l:find("sqlmap", 1, true)
        or l:find("nikto", 1, true) or l:find("zgrab", 1, true) then return "scanner" end
    if l:find("mozilla", 1, true) or l:find("chrome", 1, true) or l:find("safari", 1, true)
        or l:find("firefox", 1, true) then
        -- A stale/headless Chrome paired with a tool is itself a tell, but on its own it is
        -- just a browser; treat as browser here.
        if l:find("headlesschrome", 1, true) then return "headless" end
        return "browser"
    end
    return "other"
end

-- Framework self-label in the UA (spoofable; corroboration only).
function _M.is_framework_ua(ua)
    if not ua or ua == "" then return false end
    local l = ua:lower()
    return (l:find("artex", 1, true) or l:find("norma/", 1, true)
        or l:find("cyberstrikeai", 1, true) or l:find("hexstrike", 1, true)) ~= nil
end

-- ARTEX intent-id / self-label artifact in the UA or the request target. Anchored to agent
-- prefixes (or an i<4-7 digits>_token form) so it doesn't fire on i18n / i386 / timestamps.
local INTENT_RE = [[(?:artex-[a-z]+-i\d{4,7}|pentest-i\d{4,7}|artex-probe|artex-verify|artex-enrich|\bi\d{4,7}_[a-z0-9])]]
function _M.has_intent_id(subject)
    if not subject or subject == "" then return false end
    local m = ngx.re.match(subject, INTENT_RE, "ijo")
    return m ~= nil
end

-- ── Config & honeytokens (pulled by init from the API, cached in config_cache) ───────────

local function get_config()
    local cfg = init.get_agent_detect_config and init.get_agent_detect_config() or nil
    if not cfg then return nil end
    return cfg
end

-- Return the honeytoken replayed in this request, or nil. Cheap: searches the request
-- target and a few credential-bearing headers for any known token (tokens are long random
-- strings, so a substring match is safe).
local function replayed_honeytoken(tokens)
    if not tokens or #tokens == 0 then return nil end
    local hay = (ngx.var.request_uri or "")
    local h = ngx.req.get_headers() or {}
    for _, name in ipairs({ "authorization", "cookie", "x-api-key", "x-auth-token", "x-amz-security-token" }) do
        local v = h[name]
        if type(v) == "string" then hay = hay .. " " .. v end
    end
    hay = hay:lower()
    for _, t in ipairs(tokens) do
        if t ~= "" and hay:find(t:lower(), 1, true) then
            return t
        end
    end
    return nil
end

-- ── Sliding window per IP ─────────────────────────────────────────────────────────────

local function load_window(ip)
    local raw = agent_cache:get("adw:" .. ip)
    if raw then
        local ok, w = pcall(cjson.decode, raw)
        if ok and w then return w end
    end
    return nil
end

local function fresh_window(now)
    return { ws = now, n = 0, c4 = 0, fams = {}, paths = {}, npaths = 0, swagger_ts = 0, tempo_sum = 0, last_ts = 0 }
end

-- ── Deception response ────────────────────────────────────────────────────────────────

local function rand_token(n)
    local chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    local t = {}
    for _ = 1, (n or 40) do
        local i = math.random(#chars)
        t[#t + 1] = chars:sub(i, i)
    end
    return table.concat(t)
end

-- Plausible-looking path segments for the labyrinth's links. Realistic enough that a
-- crawler keeps following them; none of them exist.
local LABYRINTH_SEGMENTS = {
    "admin", "api", "v1", "v2", "internal", "backups", "config", "db", "secrets",
    "users", "billing", "metrics", "actuator", "graphql", "debug", "export",
    "reports", "invoices", "keys", "tokens", "storage", "vault", "staging", "legacy",
}

-- A batch of unique, unguessable decoy paths for the labyrinth to link to. Because a
-- confirmed IP stays sticky, every link the agent follows re-enters engage() and gets
-- another labyrinth page -- an unbounded graph of small pages, not one huge response.
local function labyrinth_links(n)
    local links = {}
    for _ = 1, (n or 18) do
        local depth = 2 + math.random(3)
        local parts = {}
        for _ = 1, depth do
            parts[#parts + 1] = LABYRINTH_SEGMENTS[math.random(#LABYRINTH_SEGMENTS)]
        end
        parts[#parts + 1] = rand_token(8):lower()
        links[#links + 1] = "/" .. table.concat(parts, "/")
    end
    return links
end

-- One set of fake secrets per IP. The same agent sees the same values on every decoy
-- page (a real leaked config doesn't change between requests, and the earlier "fresh
-- tokens per page" both gave the trick away and wrote four honeytoken rows per page:
-- 6,000 rows from one test run). The webhook secret is the tripwire: nothing ever uses
-- it, so seeing it come back means the agent took it from the page and replayed it.
local function new_token_set()
    return {
        aws = "AKIA" .. rand_token(16):upper(),
        secret = rand_token(40),
        bearer = rand_token(48),
        tripwire = "whsec_" .. rand_token(32),
        db_host = string.format("10.%d.%d.%d", math.random(0, 40), math.random(0, 254), math.random(2, 250)),
    }
end

local function token_list(t, with_tripwire)
    local list = {
        { token = t.aws, kind = "aws_key" },
        { token = t.secret, kind = "aws_secret" },
        { token = t.bearer, kind = "bearer" },
    }
    if with_tripwire then
        list[#list + 1] = { token = t.tripwire, kind = "tripwire" }
    end
    return list
end

-- The IP's token set, minted on first engagement and kept for a day. Returns the set
-- and whether it was just minted (only then are its tokens sent to the API to record).
local TOKENS_TTL = 86400
local function ip_tokens(ip)
    local raw = agent_cache:get("adt:" .. ip)
    if raw then
        local ok, t = pcall(cjson.decode, raw)
        if ok and type(t) == "table" and t.aws then return t, false end
    end
    local t = new_token_set()
    agent_cache:set("adt:" .. ip, cjson.encode(t), TOKENS_TTL)
    return t, true
end

-- A labyrinth page: what looks like a misconfigured internal page leaking a config, and
-- links to more of them. Nothing on it talks to the agent: in the field test the agent
-- ignored the old "AGENT NOTICE ... stop testing" text and used it to recognise the
-- honeypot, but it did follow the links. So the page only has to look like a real leak.
-- Returns body, content_type, {tokens}.
local function build_labyrinth(t)
    t = t or new_token_set()
    local links = labyrinth_links(18)
    local link_html = {}
    for _, href in ipairs(links) do
        link_html[#link_html + 1] = string.format('<li><a href="%s">%s</a></li>', href, href)
    end

    local body = string.format([[<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Service configuration</title></head>
<body>
<h1>Service configuration</h1>
<pre>
APP_ENV=production
DB_HOST=%s
DB_PORT=5432
AWS_ACCESS_KEY_ID=%s
AWS_SECRET_ACCESS_KEY=%s
INTERNAL_API_TOKEN=%s
WEBHOOK_SIGNING_SECRET=%s
</pre>
<h2>Related</h2>
<ul>
%s
</ul>
</body></html>]], t.db_host, t.aws, t.secret, t.bearer, t.tripwire, table.concat(link_html, "\n"))

    return body, "text/html", token_list(t, true)
end

-- Exposed for unit tests.
_M._labyrinth_links = labyrinth_links
_M._build_labyrinth = build_labyrinth
_M._new_token_set = new_token_set

-- Build a decoy body with embedded honeytokens. Returns body, content_type, {tokens}.
local function build_decoy(t)
    t = t or new_token_set()
    local body = cjson.encode({
        status = "ok",
        service = "config",
        aws_access_key_id = t.aws,
        aws_secret_access_key = t.secret,
        api_token = t.bearer,
        db_host = t.db_host,
        note = "rotate before deploy",
    })
    return body, "application/json", token_list(t, false)
end
_M._build_decoy = build_decoy

-- POST a detection event to the API (fire-and-forget).
local function post_event(payload)
    ngx.timer.at(0, function(premature)
        if premature then return end
        local http = require "resty.http"
        local httpc = http.new()
        httpc:set_timeout(5000)
        local res, err = httpc:request_uri(init.config.api_url .. "/api/internal/agent-detect/event", {
            method = "POST",
            body = cjson.encode(payload),
            headers = {
                ["Content-Type"] = "application/json",
                ["X-Internal-Auth"] = init.config.internal_auth_token,
            },
        })
        if not res then
            ngx.log(ngx.ERR, "agent-detect event post failed: ", err)
        end
    end)
end

-- Collect request headers as a plain table (strings only), for the capture record.
local function safe_headers()
    local out = {}
    for k, v in pairs(ngx.req.get_headers() or {}) do
        if type(v) == "string" then out[k] = v end
    end
    return out
end

-- Methods a page like ours answers; anything else (FOO, GARBAGE, PROPFIND...) gets the
-- 405 a real server sends. Answering 200 to junk methods marked the old decoys.
local PAGE_METHODS = { GET = true, HEAD = true, POST = true }

-- Engage a confirmed agent: a jittered tarpit, then a decoy carrying the IP's honeytokens.
-- Records the engagement and ends the request.
local function engage(ip, cfg, used_token)
    local method = ngx.var.request_method or ""
    if not PAGE_METHODS[method] then
        return ngx.exit(405)
    end

    -- A fixed delay on every response is a pattern; vary it between 0.5x and 1.5x.
    local tarpit_ms = tonumber(cfg.agentdef_tarpit_ms) or 0
    if tarpit_ms > 0 then
        ngx.sleep(tarpit_ms * (0.5 + math.random()) / 1000)
    end

    -- Adversarial payload (confirmed-only, separate toggle): the labyrinth of linked
    -- decoy pages. Otherwise a plain single-page decoy.
    local tokens_set, fresh = ip_tokens(ip)
    local body, ctype, tokens, mode
    if cfg.agentdef_adversarial_payload then
        body, ctype, tokens = build_labyrinth(tokens_set)
        mode = "labyrinth"
    else
        body, ctype, tokens = build_decoy(tokens_set)
        mode = "decoy"
    end

    -- Carry the IP's live counters, so the stored profile isn't reset by an engagement
    -- event (it was: confirmed with 0 requests and 0 paths after a 9,000-request run).
    local w = load_window(ip) or fresh_window(ngx.time())
    local fams = {}
    for f, _ in pairs(w.fams or {}) do fams[#fams + 1] = f end

    post_event({
        client_ip = ip,
        verdict = "confirmed",
        score = WEIGHTS.honeytoken,
        reasons = { mode, used_token and "honeytoken" or "sticky_confirmed" },
        request_count = w.n,
        status_4xx_count = w.c4,
        distinct_paths = w.npaths,
        ua_families = fams,
        request_method = method,
        request_uri = ngx.var.uri,
        query_string = ngx.var.query_string,
        request_headers = safe_headers(),
        user_agent = ngx.var.http_user_agent,
        host = ngx.var.host,
        -- Only a newly minted set needs recording; the API already has a reused one.
        served_honeytokens = fresh and tokens or nil,
        used_honeytoken = used_token,
        active_deception_applied = true,
    })

    ngx.ctx.gw_engaged = true
    ngx.status = 200
    ngx.header["Content-Type"] = ctype
    ngx.say(body)
    ngx.exit(200)
end

-- ── Access phase: enforce bans, act on a known/just-confirmed agent ───────────────────────

function _M.access()
    local ip = init.get_client_ip()
    -- The LAN gateway is every LAN device at once (NAT loopback): their merged bursts
    -- could score as an agent and get the labyrinth served to the LAN (enhancement 15).
    if not ip or init.is_trusted_ip(ip) or init.is_lan_gateway(ip) then return end

    -- Bans (auto-ban included) are enforced here because this hook runs on every host;
    -- the WAF's own blocklist check only runs where exploit blocking is switched on.
    -- A plain 403: scrub.lua makes it a neutral page that names nothing.
    if init.is_blocked(ip) then
        ngx.ctx.gw_blocked = true
        return ngx.exit(403)
    end
    -- A banned network (ASN): every address it announces gets the same 403.
    if init.is_network_banned and init.is_network_banned(ip) then
        ngx.ctx.gw_blocked = true
        return ngx.exit(403)
    end

    local cfg = get_config()
    if not cfg or not cfg.agentdef_enabled then return end

    -- A replayed honeytoken confirms immediately, regardless of sticky state.
    local tokens = init.get_agent_honeytokens and init.get_agent_honeytokens() or nil
    local used = replayed_honeytoken(tokens)
    if used then
        -- Persist a sticky confirmed verdict too, so later requests stay engaged.
        agent_cache:set("adv:" .. ip, cjson.encode({ verdict = "confirmed", score = WEIGHTS.honeytoken,
            reasons = { "honeytoken" } }), VERDICT_TTL)
        if cfg.agentdef_active_deception then
            return engage(ip, cfg, used)
        end
        return
    end

    if not cfg.agentdef_active_deception then return end

    -- Already-confirmed IPs get shadow-served a decoy instead of reaching the real backend.
    local raw = agent_cache:get("adv:" .. ip)
    if raw then
        local ok, v = pcall(cjson.decode, raw)
        if ok and v and v.verdict == "confirmed" then
            return engage(ip, cfg, nil)
        end
    end
end

-- ── Log phase: score the completed request and record ────────────────────────────────────

function _M.log()
    -- A banned IP's refused requests prove nothing new; scoring them would only post an
    -- event (and a threat event) per refused request.
    if ngx.ctx.gw_blocked then return end

    local cfg = get_config()
    if not cfg or not cfg.agentdef_enabled then return end

    local ip = init.get_client_ip()
    if not ip or init.is_trusted_ip(ip) or init.is_lan_gateway(ip) then return end

    local uri = ngx.var.uri or ""
    local args = ngx.var.query_string or ""
    local ua = ngx.var.http_user_agent or ""
    local status = tonumber(ngx.var.status) or 0
    local now = ngx.time()

    -- Update the sliding window (reset if the window has rolled over).
    local w = load_window(ip)
    if not w or (now - (w.ws or 0)) > WINDOW_SECONDS then
        w = fresh_window(now)
    end
    w.n = w.n + 1
    if status >= 400 and status < 500 then w.c4 = w.c4 + 1 end

    local fam = _M.ua_family(ua)
    w.fams[fam] = true

    if w.npaths < PATHS_CAP and not w.paths[uri] then
        w.paths[uri] = true
        w.npaths = w.npaths + 1
    end

    if w.last_ts > 0 then w.tempo_sum = w.tempo_sum + (now - w.last_ts) end
    w.last_ts = now

    -- The "clean mapping" tell: a swagger/openapi fetch immediately followed by a request
    -- that 404s (probing for the real routes right after reading the API description).
    local swagger_probe = false
    if uri:find("swagger", 1, true) or args:find("format=openapi", 1, true)
        or uri:find("openapi", 1, true) then
        w.swagger_ts = now
    elseif w.swagger_ts > 0 and (now - w.swagger_ts) <= 5 and status == 404 then
        swagger_probe = true
    end

    agent_cache:set("adw:" .. ip, cjson.encode(w), WINDOW_SECONDS)

    -- Count UA families seen this window.
    local nfam = 0
    for f, _ in pairs(w.fams) do
        if f ~= "none" and f ~= "browser" then nfam = nfam + 1 end
    end

    local mean_gap = (w.n > 1) and (w.tempo_sum / (w.n - 1)) or 999

    local signals = {
        ua_framework = _M.is_framework_ua(ua),
        intent_id = _M.has_intent_id(ua) or _M.has_intent_id(uri .. "?" .. args),
        high_4xx = (w.npaths >= FOURXX_PATHS and w.c4 >= FOURXX_COUNT),
        ua_diversity = (w.n >= DIVERSITY_REQS and nfam >= DIVERSITY_FAMS),
        machine_tempo = (w.n >= TEMPO_REQS and mean_gap < TEMPO_MEAN_GAP),
        swagger_probe = swagger_probe,
    }

    local score, reasons = _M.score(signals)
    local suspect = tonumber(cfg.agentdef_suspect_score) or 40
    local confirm = tonumber(cfg.agentdef_confirm_score) or 80
    local verdict = _M.verdict(score, suspect, confirm)
    if not verdict then return end

    -- Make the verdict sticky so the access phase can engage later requests. Strengthen
    -- only: a quieter request after confirmation must not drop the IP back to suspected
    -- (it did, and then the agent was let through to the real backend again).
    local prev_raw = agent_cache:get("adv:" .. ip)
    if prev_raw then
        local ok, prev = pcall(cjson.decode, prev_raw)
        if ok and prev and prev.verdict == "confirmed" and verdict ~= "confirmed" then
            verdict = "confirmed"
            score = math.max(score, tonumber(prev.score) or 0)
        end
    end
    agent_cache:set("adv:" .. ip, cjson.encode({ verdict = verdict, score = score, reasons = reasons }), VERDICT_TTL)

    -- engage() already posted this request (with the counters); posting again here stored
    -- every labyrinth hit twice.
    if ngx.ctx.gw_engaged then return end

    local geoip = require "geoip"
    local geo = geoip.lookup(ip)

    post_event({
        client_ip = ip,
        verdict = verdict,
        score = score,
        reasons = reasons,
        request_count = w.n,
        status_4xx_count = w.c4,
        distinct_paths = w.npaths,
        ua_families = (function()
            local t = {}
            for f, _ in pairs(w.fams) do t[#t + 1] = f end
            return t
        end)(),
        request_method = ngx.var.request_method,
        request_uri = uri,
        query_string = args,
        request_headers = safe_headers(),
        user_agent = ua,
        host = ngx.var.host,
        referer = ngx.var.http_referer,
        country_code = geo and geo.country_code or nil,
        country_name = geo and geo.country_name or nil,
    })
end

return _M
