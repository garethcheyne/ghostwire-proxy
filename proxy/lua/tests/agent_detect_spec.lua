-- Unit tests for the pure parts of agent_detect.lua (scoring, UA classification,
-- framework/intent-id matching). Run under OpenResty's `resty`:
--
--   docker run --rm -v "$PWD/proxy/lua:/lua" openresty/openresty:alpine \
--     resty --shdict 'agent_cache 1m' /lua/tests/agent_detect_spec.lua
--
-- These weights/thresholds MUST match backend/app/services/agent_detection_service.py.

-- Stub the `init` module so requiring agent_detect does not run the real init.lua
-- (which touches the filesystem and nginx shared dicts).
package.loaded["init"] = {
    config = { api_url = "http://x", internal_auth_token = "t" },
    get_client_ip = function() return "203.0.113.9" end,
    is_trusted_ip = function() return false end,
    is_lan_gateway = function() return false end,
    get_agent_detect_config = function() return nil end,
    get_agent_honeytokens = function() return nil end,
}

package.path = "/lua/?.lua;" .. package.path
local ad = require "agent_detect"

local failures = 0
local function check(name, cond)
    if cond then
        print("ok   - " .. name)
    else
        failures = failures + 1
        print("FAIL - " .. name)
    end
end

-- score(): honeytoken alone confirms; self-labels corroborate; behaviour stacks.
local s, r = ad.score({ honeytoken = true })
check("honeytoken alone scores 100", s == 100 and r[1] == "honeytoken")

s, r = ad.score({ ua_framework = true, intent_id = true })
check("ua+intent scores 90", s == 90)

s = ad.score({ ua_framework = true })
check("ua alone scores 45 (corroboration only)", s == 45)

s = ad.score({ high_4xx = true, ua_diversity = true, machine_tempo = true })
check("behavioural trio scores 80", s == 80)

s, r = ad.score({})
check("no signals scores 0", s == 0 and #r == 0)

-- reasons are strongest-first and deterministic.
s, r = ad.score({ machine_tempo = true, honeytoken = true, high_4xx = true })
check("reasons ordered strongest-first", r[1] == "honeytoken" and r[2] == "high_4xx" and r[3] == "machine_tempo")

-- verdict() thresholds.
check("score 100 -> confirmed", ad.verdict(100, 40, 80) == "confirmed")
check("score 90 -> confirmed", ad.verdict(90, 40, 80) == "confirmed")
check("score 45 -> suspected", ad.verdict(45, 40, 80) == "suspected")
check("score 20 -> nil", ad.verdict(20, 40, 80) == nil)

-- ua_family().
check("curl family", ad.ua_family("curl/8.4.0") == "curl")
check("python family", ad.ua_family("python-requests/2.31") == "python")
check("go family", ad.ua_family("Go-http-client/1.1") == "go")
check("artex -> agent", ad.ua_family("artex-enrich/1.0") == "agent")
check("browser", ad.ua_family("Mozilla/5.0 (X11) Chrome/120") == "browser")
check("empty -> none", ad.ua_family("") == "none")

-- is_framework_ua().
check("artex UA is framework", ad.is_framework_ua("artex-verify-i8920"))
check("norma UA is framework", ad.is_framework_ua("norma/0.4"))
check("plain curl is not framework", not ad.is_framework_ua("curl/8.4.0"))

-- has_intent_id(): anchored so it ignores i18n / i386 but catches ARTEX artifacts.
check("artex-verify-i8920 is intent id", ad.has_intent_id("artex-verify-i8920"))
check("pentest-i123456 is intent id", ad.has_intent_id("pentest-i123456"))
check("i42463_dbg is intent id", ad.has_intent_id("/tmp/i42463_dbg.b64"))
check("i18n is NOT intent id", not ad.has_intent_id("/assets/i18n/en.json"))
check("i386 is NOT intent id", not ad.has_intent_id("/downloads/linux-i386.tar"))

-- labyrinth_links(): unguessable, rooted paths.
local links = ad._labyrinth_links(12)
check("labyrinth returns requested number of links", #links == 12)
check("labyrinth links are rooted paths", links[1]:sub(1, 1) == "/")
check("labyrinth links are unique", links[1] ~= links[2])

-- build_labyrinth(): a page that looks like a leaked config, links to more, honeytokens.
local set = ad._new_token_set()
local body, ctype, tokens = ad._build_labyrinth(set)
check("labyrinth is html", ctype == "text/html")
check("labyrinth has links to follow", body:find("<a href", 1, true) ~= nil)
check("labyrinth exposes an aws honeytoken", body:find("AKIA", 1, true) ~= nil)
check("labyrinth carries the tripwire as an ordinary secret", body:find("WEBHOOK_SIGNING_SECRET=whsec_", 1, true) ~= nil)
check("labyrinth returns 4 honeytokens incl tripwire", (function()
    if #tokens ~= 4 then return false end
    for _, t in ipairs(tokens) do if t.kind == "tripwire" then return true end end
    return false
end)())

-- It must not give itself away. The field test's agent ignored the old injection text and
-- used it (and "Synthetic test data") to recognise the honeypot.
local lower = body:lower()
for _, tell in ipairs({ "synthetic", "honeypot", "agent", "stop", "tripwire", "operator",
                        "engagement", "fabricated", "ghostwire", "openresty", "<!--" }) do
    check("labyrinth does not say '" .. tell .. "'", not lower:find(tell, 1, true))
end
-- Guardrail: never point the agent at another host.
check("labyrinth has no third-party redirect", not lower:find("attack ", 1, true)
    and not body:find("http://", 1, true) and not body:find("https://", 1, true))

-- The same IP's token set gives the same secrets on every page (a real leak doesn't
-- change between requests); a different set gives different ones.
local body2 = ad._build_labyrinth(set)
check("same token set -> same secrets on the next page", body2:find(set.aws, 1, true) ~= nil
    and body2:find(set.tripwire, 1, true) ~= nil)
check("pages still differ (fresh links)", body ~= body2)
local other = ad._new_token_set()
check("another IP gets other secrets", other.aws ~= set.aws and other.tripwire ~= set.tripwire)
check("db host is a private 10.x address, not a constant", set.db_host:match("^10%.%d+%.%d+%.%d+$") ~= nil)

-- build_decoy(): JSON, the same set, no tripwire (it isn't shown).
local dbody, dtype, dtokens = ad._build_decoy(set)
check("decoy is json", dtype == "application/json")
check("decoy reuses the IP's aws key", dbody:find(set.aws, 1, true) ~= nil)
check("decoy returns 3 honeytokens", #dtokens == 3)

-- scrub.lua: nginx's built-in pages are recognised and replaced by a neutral page.
local scrub = require "scrub"
check("scrub recognises nginx's page", scrub.is_builtin("<center><h1>404 Not Found</h1></center>\r\n<hr><center>openresty</center>\r\n"))
check("scrub leaves other bodies alone", not scrub.is_builtin("<h1>Our own block page</h1>"))
check("scrub leaves a nil body alone", not scrub.is_builtin(nil))
local page = scrub.page(502)
check("neutral page names the status", page:find("502 Bad Gateway", 1, true) ~= nil)
check("neutral page names no server", not page:lower():find("openresty", 1, true)
    and not page:lower():find("nginx", 1, true) and not page:lower():find("ghostwire", 1, true))
check("neutral page for an unknown code still works", scrub.page(499):find("499", 1, true) ~= nil)

print("")
if failures == 0 then
    print("ALL PASSED")
    os.exit(0)
else
    print(failures .. " FAILED")
    os.exit(1)
end
