"""Origin lock (refuse connections that don't come from the host's CDN edge) and per-domain edge defaults."""

import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from app.core.edge_providers import CDN_PROVIDERS, EDGE_PROVIDERS, covering_domain, edge_var, origin_lock_error
from app.models.edge_domain import EdgeDomain
from app.models.proxy_host import ProxyHost
from app.schemas.proxy_host import ProxyHostCreate
from app.services import edge_service
from app.services.openresty_service import (
    CDN_REAL_IP_HEADERS,
    generate_edge_origins_config,
    generate_server_block,
    set_trusted_proxy_ranges,
)
from pydantic import ValidationError
from sqlalchemy import select

CF_RANGES = ["173.245.48.0/20", "2400:cb00::/32"]


@pytest.fixture(autouse=True)
def cf_ranges():
    set_trusted_proxy_ranges({"cloudflare": CF_RANGES, "imperva": []})
    yield
    set_trusted_proxy_ranges({})


def _host(**kw) -> ProxyHost:
    values = {
        "id": str(uuid.uuid4()),
        "domain_names": ["app.example.com"],
        "forward_scheme": "http",
        "forward_host": "10.0.0.5",
        "forward_port": 8080,
        "cdn_provider": "cloudflare",
        "origin_lock": True,
        "origin_lock_allow_lan": True,
    }
    values.update(kw)
    host = ProxyHost(**values)
    host.upstream_servers = []
    host.locations = []
    return host


# ---------------------------------------------------------------------------
# Provider registry
# ---------------------------------------------------------------------------


class TestRegistry:
    def test_every_provider_has_a_real_ip_header(self):
        assert set(CDN_REAL_IP_HEADERS) == set(CDN_PROVIDERS) == set(EDGE_PROVIDERS)
        assert CDN_REAL_IP_HEADERS["cloudflare"] == "CF-Connecting-IP"

    def test_only_cloudflare_can_be_locked_for_now(self):
        assert [p.id for p in EDGE_PROVIDERS.values() if p.lockable] == ["cloudflare"]

    @pytest.mark.parametrize("provider", ["none", "imperva", "generic"])
    def test_lock_refused_without_a_lockable_provider(self, provider):
        assert origin_lock_error(provider, True)
        assert origin_lock_error(provider, False) is None

    def test_lock_allowed_for_cloudflare(self):
        assert origin_lock_error("cloudflare", True) is None

    def test_edge_var(self):
        assert edge_var("cloudflare", True) == "$gw_edge_cloudflare_lan"
        assert edge_var("cloudflare", False) == "$gw_edge_cloudflare"


class TestCoveringDomain:
    @pytest.mark.parametrize(
        ("names", "expected"),
        [
            (["example.com", "www.example.com"], "example.com"),
            (["app.example.com"], "example.com"),
            (["*.example.com"], "example.com"),
            (["x.lab.example.com"], "lab.example.com"),  # the most specific wins
            (["lab.example.com", "www.example.com"], "example.com"),
            (["app.example.com", "app.other.nz"], None),  # names on two domains: neither
            (["notexample.com"], None),  # a suffix is not a subdomain
            (["APP.Example.com"], "example.com"),
            ([], None),
        ],
    )
    def test_covering(self, names, expected):
        assert covering_domain(names, ["example.com", "lab.example.com", "other.nz"]) == expected


# ---------------------------------------------------------------------------
# Generated nginx config
# ---------------------------------------------------------------------------


class TestServerBlock:
    def test_locked_host_checks_the_edge_with_lan(self):
        config = generate_server_block(_host())
        assert "rewrite_by_lua_block { require('origin_lock').check('gw_edge_cloudflare_lan', 'cloudflare') }" in config

    def test_locked_host_without_lan(self):
        config = generate_server_block(_host(origin_lock_allow_lan=False))
        assert "check('gw_edge_cloudflare', 'cloudflare')" in config

    def test_unlocked_host_has_no_check(self):
        config = generate_server_block(_host(origin_lock=False))
        assert "origin_lock" not in config
        assert "rewrite_by_lua" not in config

    def test_lock_left_out_when_the_provider_has_no_ranges(self):
        set_trusted_proxy_ranges({})
        config = generate_server_block(_host())
        assert "rewrite_by_lua" not in config
        assert "not enforced" in config

    def test_lock_left_out_for_a_provider_that_cannot_be_locked(self):
        set_trusted_proxy_ranges({"cloudflare": CF_RANGES, "imperva": ["199.83.128.0/21"]})
        config = generate_server_block(_host(cdn_provider="imperva"))
        assert "rewrite_by_lua" not in config

    def test_check_is_at_server_level_on_both_listeners(self):
        cert = SimpleNamespace(id="c1", certificate=None, certificate_key=None, domain_names=["app.example.com"])
        host = _host(ssl_enabled=True, ssl_force=False, certificate_id="c1")
        config = generate_server_block(host, cert)
        assert config.count("require('origin_lock')") == config.count("server {") >= 1


class TestEdgeOriginsConfig:
    def test_geo_blocks_for_cloudflare(self):
        config = generate_edge_origins_config()
        assert "geo $realip_remote_addr $gw_edge_cloudflare {" in config
        assert "geo $realip_remote_addr $gw_edge_cloudflare_lan {" in config
        assert config.count("    173.245.48.0/20 1;") == 2
        assert config.count("    2400:cb00::/32 1;") == 2
        assert config.count("    default 0;") == 2

    def test_lan_only_in_the_lan_variant(self):
        config = generate_edge_origins_config()
        plain, lan = config.split("$gw_edge_cloudflare_lan", 1)
        assert "192.168.0.0/16" not in plain
        assert "192.168.0.0/16 1;" in lan
        assert "10.0.0.0/8 1;" in lan

    def test_no_geo_for_providers_that_cannot_be_locked(self):
        set_trusted_proxy_ranges({"cloudflare": CF_RANGES, "imperva": ["199.83.128.0/21"]})
        assert "gw_edge_imperva" not in generate_edge_origins_config()


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------


class TestSchemas:
    def test_create_with_lock_needs_cloudflare(self):
        with pytest.raises(ValidationError, match="front-facing CDN"):
            ProxyHostCreate(domain_names=["a.example.com"], forward_host="h", forward_port=80, origin_lock=True)

    def test_create_with_lock_on_cloudflare(self):
        data = ProxyHostCreate(
            domain_names=["a.example.com"],
            forward_host="h",
            forward_port=80,
            cdn_provider="cloudflare",
            origin_lock=True,
        )
        assert data.origin_lock and data.origin_lock_allow_lan


# ---------------------------------------------------------------------------
# DNS status
# ---------------------------------------------------------------------------


DNS_RECORDS = [
    {"type": "CNAME", "name": "app.example.com", "proxied": True},
    {"type": "CNAME", "name": "plain.example.com", "proxied": False},
    {"type": "A", "name": "*.lab.example.com", "proxied": True},
    {"type": "TXT", "name": "txt.example.com"},
]


class TestRecordStatus:
    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("app.example.com", "proxied"),
            ("plain.example.com", "dns_only"),
            ("x.lab.example.com", "proxied"),  # answered by the wildcard
            ("txt.example.com", "missing"),  # not a web record
            ("gone.example.com", "missing"),
        ],
    )
    def test_status(self, name, expected):
        assert edge_service._record_status(name, DNS_RECORDS) == expected


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------


@pytest.fixture
def nginx_ok():
    """Config generation and reload pass without touching nginx or the disk."""
    with (
        patch("app.api.routes.proxy_hosts.generate_all_configs", new=AsyncMock(return_value=[])),
        patch("app.api.routes.proxy_hosts.backup_configs"),
        patch("app.api.routes.proxy_hosts.test_nginx_config", return_value=(True, "ok")),
        patch("app.api.routes.proxy_hosts.reload_nginx", return_value=(True, "ok")),
        patch("app.api.routes.proxy_hosts.cache_delete_prefix", new=AsyncMock()),
    ):
        yield


def _payload(name="app.example.com", **kw):
    data = {"domain_names": [name], "forward_host": "10.0.0.5", "forward_port": 8080}
    data.update(kw)
    return data


class TestHostApi:
    async def test_new_host_takes_its_domain_defaults(self, client, auth_headers, nginx_ok, db_session):
        db_session.add(EdgeDomain(domain="example.com", cdn_provider="cloudflare", origin_lock=True))
        await db_session.commit()
        r = await client.post("/api/proxy-hosts/", headers=auth_headers, json=_payload())
        assert r.status_code == 201, r.text
        body = r.json()
        assert (body["cdn_provider"], body["origin_lock"], body["origin_lock_allow_lan"]) == ("cloudflare", True, True)

    async def test_explicit_values_beat_the_defaults(self, client, auth_headers, nginx_ok, db_session):
        db_session.add(EdgeDomain(domain="example.com", cdn_provider="cloudflare", origin_lock=True))
        await db_session.commit()
        r = await client.post("/api/proxy-hosts/", headers=auth_headers, json=_payload(cdn_provider="none"))
        assert r.status_code == 201, r.text
        assert (r.json()["cdn_provider"], r.json()["origin_lock"]) == ("none", False)

    async def test_host_on_another_domain_gets_no_defaults(self, client, auth_headers, nginx_ok, db_session):
        db_session.add(EdgeDomain(domain="example.com", cdn_provider="cloudflare", origin_lock=True))
        await db_session.commit()
        r = await client.post("/api/proxy-hosts/", headers=auth_headers, json=_payload("www.client.co.nz"))
        assert (r.json()["cdn_provider"], r.json()["origin_lock"]) == ("none", False)

    async def test_update_cannot_lock_an_unfronted_host(self, client, auth_headers, nginx_ok):
        host = (await client.post("/api/proxy-hosts/", headers=auth_headers, json=_payload())).json()
        r = await client.put(f"/api/proxy-hosts/{host['id']}", headers=auth_headers, json={"origin_lock": True})
        assert r.status_code == 422
        assert "front-facing CDN" in r.text

    async def test_update_cannot_drop_the_provider_under_a_lock(self, client, auth_headers, nginx_ok):
        host = (
            await client.post(
                "/api/proxy-hosts/", headers=auth_headers, json=_payload(cdn_provider="cloudflare", origin_lock=True)
            )
        ).json()
        r = await client.put(f"/api/proxy-hosts/{host['id']}", headers=auth_headers, json={"cdn_provider": "generic"})
        assert r.status_code == 422


class TestEdgeApi:
    async def test_providers(self, client, auth_headers):
        r = await client.get("/api/edge/providers", headers=auth_headers)
        assert r.status_code == 200
        providers = {p["id"]: p for p in r.json()["providers"]}
        assert providers["cloudflare"]["lockable"] is True
        assert providers["cloudflare"]["range_count"] > 0  # the bundled snapshot
        assert providers["none"]["lockable"] is False

    async def test_domain_crud_and_apply(self, client, auth_headers, nginx_ok, db_session):
        for name in ("example.com", "www.example.com", "app.example.com"):
            await client.post("/api/proxy-hosts/", headers=auth_headers, json=_payload(name))
        await client.post("/api/proxy-hosts/", headers=auth_headers, json=_payload("www.client.co.nz"))

        r = await client.post(
            "/api/edge/domains",
            headers=auth_headers,
            json={"domain": " Example.COM. ", "cdn_provider": "cloudflare", "origin_lock": True},
        )
        assert r.status_code == 201, r.text
        domain = r.json()
        assert domain["domain"] == "example.com"
        assert len(domain["hosts"]) == 3
        assert not any(h["matches"] for h in domain["hosts"])

        r = await client.post("/api/edge/domains", headers=auth_headers, json={"domain": "example.com"})
        assert r.status_code == 409

        r = await client.post(f"/api/edge/domains/{domain['id']}/apply", headers=auth_headers)
        assert r.status_code == 200, r.text
        assert r.json()["updated"] == 3

        hosts = (await db_session.execute(select(ProxyHost))).scalars().all()
        locked = sorted(h.domain_names[0] for h in hosts if h.origin_lock and h.cdn_provider == "cloudflare")
        assert locked == ["app.example.com", "example.com", "www.example.com"]
        client_host = next(h for h in hosts if h.domain_names[0] == "www.client.co.nz")
        assert (client_host.cdn_provider, client_host.origin_lock) == ("none", False)

        r = await client.post(f"/api/edge/domains/{domain['id']}/apply", headers=auth_headers)
        assert r.json()["updated"] == 0

        r = await client.get("/api/edge/domains", headers=auth_headers)
        assert all(h["matches"] for h in r.json()[0]["hosts"])

        r = await client.put(
            f"/api/edge/domains/{domain['id']}",
            headers=auth_headers,
            json={"cdn_provider": "cloudflare", "origin_lock": True, "origin_lock_allow_lan": False},
        )
        assert r.status_code == 200
        assert not any(h["matches"] for h in r.json()["hosts"])

        r = await client.delete(f"/api/edge/domains/{domain['id']}", headers=auth_headers)
        assert r.status_code == 204
        # Removing the defaults leaves the hosts as they are
        hosts = (await db_session.execute(select(ProxyHost).where(ProxyHost.origin_lock == True))).scalars().all()
        assert len(hosts) == 3

    @pytest.mark.parametrize(
        "body",
        [
            {"domain": "not a domain"},
            {"domain": "localhost"},
            {"domain": "example.com", "origin_lock": True},  # lock without a CDN
            {"domain": "example.com", "cdn_provider": "akamai"},
        ],
    )
    async def test_domain_validation(self, client, auth_headers, body):
        r = await client.post("/api/edge/domains", headers=auth_headers, json=body)
        assert r.status_code == 422

    async def test_regular_user_cannot_change_defaults(self, client, user_auth_headers):
        r = await client.post("/api/edge/domains", headers=user_auth_headers, json={"domain": "example.com"})
        assert r.status_code == 403

    async def test_dns_check_without_a_provider(self, client, auth_headers):
        r = await client.post("/api/edge/dns-check", headers=auth_headers, json={"names": ["app.example.com"]})
        assert r.status_code == 200
        assert r.json()["status"] == {"app.example.com": "unmanaged"}
