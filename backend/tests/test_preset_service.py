"""Tests for preset service — list, get, and apply security presets."""

from unittest.mock import patch

import pytest
from app.services.preset_service import apply_preset, get_preset, list_presets


class TestListPresets:
    """Tests for listing security presets."""

    def test_list_all_presets(self):
        presets = list_presets()
        assert isinstance(presets, list)
        assert len(presets) > 0

    def test_preset_has_required_fields(self):
        presets = list_presets()
        for preset in presets:
            assert "id" in preset
            assert "name" in preset
            assert "description" in preset
            assert "category" in preset
            assert "rule_count" in preset

    def test_filter_by_waf_category(self):
        presets = list_presets(category="waf")
        assert all(p["category"] == "waf" for p in presets)

    def test_filter_by_geoip_category(self):
        presets = list_presets(category="geoip")
        assert all(p["category"] == "geoip" for p in presets)

    def test_filter_by_rate_limit_category(self):
        presets = list_presets(category="rate_limit")
        assert all(p["category"] == "rate_limit" for p in presets)

    def test_filter_by_threat_response_category(self):
        presets = list_presets(category="threat_response")
        assert all(p["category"] == "threat_response" for p in presets)

    def test_filter_nonexistent_category(self):
        presets = list_presets(category="nonexistent")
        assert presets == []

    def test_presets_have_valid_severity(self):
        presets = list_presets()
        for preset in presets:
            assert preset["severity"] in ("low", "medium", "high", "critical")

    def test_presets_have_positive_rule_count(self):
        presets = list_presets()
        for preset in presets:
            assert preset["rule_count"] > 0

    def test_list_presets_no_dir(self, tmp_path):
        """Test with non-existent presets directory."""
        with patch("app.services.preset_service.PRESETS_DIR", tmp_path / "nope"):
            result = list_presets()
        assert result == []


class TestGetPreset:
    """Tests for getting preset details."""

    def test_get_existing_preset(self):
        presets = list_presets()
        if presets:
            preset = get_preset(presets[0]["id"])
            assert preset is not None
            assert preset["id"] == presets[0]["id"]

    def test_get_nonexistent_preset(self):
        result = get_preset("does-not-exist")
        assert result is None

    def test_get_preset_has_rules(self):
        presets = list_presets(category="waf")
        if presets:
            preset = get_preset(presets[0]["id"])
            assert "rules" in preset or "thresholds" in preset

    def test_get_preset_no_dir(self, tmp_path):
        with patch("app.services.preset_service.PRESETS_DIR", tmp_path / "nope"):
            result = get_preset("any-id")
        assert result is None

    def test_get_rate_limit_preset(self):
        preset = get_preset("ratelimit-api")
        if preset:
            assert preset["category"] == "rate_limit"
            assert "rules" in preset

    def test_get_waf_preset(self):
        presets = list_presets(category="waf")
        if presets:
            preset = get_preset(presets[0]["id"])
            assert "rules" in preset
            for rule in preset["rules"]:
                assert "name" in rule
                assert "pattern" in rule


class TestApplyPreset:
    """Tests for applying presets to the database."""

    @pytest.mark.asyncio
    async def test_apply_waf_preset(self, db_session):
        presets = list_presets(category="waf")
        if not presets:
            pytest.skip("No WAF presets available")
        result = await apply_preset(presets[0]["id"], db_session, "test-user-id")
        assert result["category"] == "waf"
        assert result["items_created"] > 0
        assert all(item["type"] == "waf_rule" for item in result["items"])

    @pytest.mark.asyncio
    async def test_apply_geoip_preset(self, db_session):
        presets = list_presets(category="geoip")
        if not presets:
            pytest.skip("No GeoIP presets available")
        result = await apply_preset(presets[0]["id"], db_session, "test-user-id")
        assert result["category"] == "geoip"
        assert result["items_created"] > 0

    @pytest.mark.asyncio
    async def test_apply_rate_limit_preset(self, db_session):
        presets = list_presets(category="rate_limit")
        if not presets:
            pytest.skip("No rate limit presets available")
        result = await apply_preset(presets[0]["id"], db_session, "test-user-id")
        assert result["category"] == "rate_limit"
        assert result["items_created"] > 0

    @pytest.mark.asyncio
    async def test_apply_threat_response_preset(self, db_session):
        presets = list_presets(category="threat_response")
        if not presets:
            pytest.skip("No threat_response presets available")
        result = await apply_preset(presets[0]["id"], db_session, "test-user-id")
        assert result["category"] == "threat_response"
        assert result["items_created"] > 0

    @pytest.mark.asyncio
    async def test_apply_nonexistent_preset(self, db_session):
        with pytest.raises(ValueError, match="Preset not found"):
            await apply_preset("nonexistent", db_session, "test-user-id")

    @pytest.mark.asyncio
    async def test_apply_preset_creates_audit_log(self, db_session):
        from app.models.audit_log import AuditLog
        from sqlalchemy import select

        presets = list_presets(category="waf")
        if not presets:
            pytest.skip("No WAF presets available")
        await apply_preset(presets[0]["id"], db_session, "test-user-id", client_ip="127.0.0.1")

        result = await db_session.execute(select(AuditLog).where(AuditLog.action == "preset_applied"))
        log = result.scalar_one_or_none()
        assert log is not None
        assert log.user_id == "test-user-id"
        assert log.ip_address == "127.0.0.1"

    @pytest.mark.asyncio
    async def test_apply_preset_with_proxy_host_id(self, db_session):
        presets = list_presets(category="rate_limit")
        if not presets:
            pytest.skip("No rate limit presets available")
        result = await apply_preset(
            presets[0]["id"],
            db_session,
            "test-user-id",
            proxy_host_id="host-123",
        )
        assert result["items_created"] > 0

    @pytest.mark.asyncio
    async def test_apply_preset_return_structure(self, db_session):
        presets = list_presets()
        if not presets:
            pytest.skip("No presets available")
        result = await apply_preset(presets[0]["id"], db_session, "test-user-id")
        assert "preset_id" in result
        assert "preset_name" in result
        assert "category" in result
        assert "items_created" in result
        assert "items" in result
        assert isinstance(result["items"], list)


class TestUploadRulePattern:
    """The WAF sees the URL only (path + "?" + query string, also percent-decoded), so the
    "Dangerous Executable Extensions" rule must not match ordinary script and page URLs."""

    @staticmethod
    def _pattern():
        import re

        rule = next(r for r in get_preset("waf-file-upload")["rules"] if r["name"] == "Dangerous Executable Extensions")
        return re.compile(rule["pattern"])

    @pytest.mark.parametrize(
        "target",
        [
            "/upload.php?file=shell.php",
            "/x?filename=evil.php5",
            "/a?upload=x.aspx&b=1",
            "/dl?path=../cmd.exe",
            "/f?file=a.php%00.jpg",
            "/x?attachment_name=run.bat",
            "/api?FilePath=c.jsp",
            "/a?upload_file[]=x.php",
            "/a?dest_path=y.cgi",
        ],
    )
    def test_matches_an_executable_in_a_file_parameter(self, target):
        assert self._pattern().search(target)

    @pytest.mark.parametrize(
        "target",
        [
            "/script.js?",
            "/recorder.js?",
            "/_next/static/chunks/1wn--tu7zyxu1.js?",
            "/swagger/static/swagger-initializer.js?",
            "/api/websites/x/pageviews?startAt=1&url=https://example.com",
            "/index.php?page=1",
            "/?redirect=/admin.php",
            "/x?file=report.pdf",
            "/x?profile=a.php",
            "/x?q=file.php",
        ],
    )
    def test_leaves_ordinary_urls_alone(self, target):
        assert not self._pattern().search(target)


class TestAdminProbeRulePattern:
    """/login, /dashboard, /panel and /portal are real sign-in, landing and app pages on self-hosted apps."""

    @staticmethod
    def _pattern():
        import re

        rule = next(r for r in get_preset("waf-scanner-detection")["rules"] if r["name"] == "Admin Panel Enumeration")
        return re.compile(rule["pattern"])

    @pytest.mark.parametrize(
        "path", ["/login", "/login/", "/dashboard", "/dashboard/", "/panel", "/panel/", "/portal", "/developers/portal"]
    )
    def test_sign_in_and_landing_pages_are_not_probes(self, path):
        assert not self._pattern().search(path)

    @pytest.mark.parametrize("path", ["/admin", "/admin/", "/cpanel", "/webmail", "/phpmyadmin/../manager"])
    def test_admin_panels_still_are(self, path):
        assert self._pattern().search(path)
