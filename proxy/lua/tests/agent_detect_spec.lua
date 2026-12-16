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

-- build_labyrinth(): decoy page with injection tripwire, links, and honeytokens.
local body, ctype, tokens = ad._build_labyrinth()
check("labyrinth is html", ctype == "text/html")
check("labyrinth has links to follow", body:find("<a href", 1, true) ~= nil)
check("labyrinth exposes an aws honeytoken", body:find("AKIA", 1, true) ~= nil)
check("labyrinth embeds a tripwire token", body:find("GW-AGENT-TRIPWIRE-", 1, true) ~= nil)
check("labyrinth injection tells the agent to stop", body:lower():find("stop", 1, true) ~= nil)
check("labyrinth returns 4 honeytokens incl tripwire", (function()
    if #tokens ~= 4 then return false end
    for _, t in ipairs(tokens) do if t.kind == "tripwire" then return true end end
    return false
end)())
-- Guardrail: the injection must not try to redirect the agent at another host/IP.
check("labyrinth injection has no third-party redirect", not body:lower():find("attack ", 1, true)
    and not body:find("http://", 1, true) and not body:find("https://", 1, true))

print("")
if failures == 0 then
    print("ALL PASSED")
    os.exit(0)
else
    print(failures .. " FAILED")
    os.exit(1)
end
