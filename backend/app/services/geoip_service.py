"""GeoIP database update service.

Downloads DB-IP's free Lite databases (updated monthly, CC BY 4.0), in the MaxMind DB format
lua-resty-maxminddb and the maxminddb package read:

- country: where an address is (GeoIP rules, the dashboards).
- asn: which network (autonomous system) announces it, for banned networks (network_ban).
  Its records are GeoLite2-ASN shaped: autonomous_system_number, autonomous_system_organization.

Both live in /data/geoip, which the proxy mounts too.
"""

import asyncio
import gzip
import logging
import shutil
from datetime import UTC, datetime
from pathlib import Path

import httpx

logger = logging.getLogger(__name__)

GEOIP_DIR = Path("/data/geoip")

DATABASES = {
    "country": {
        "filename": "GeoLite2-Country.mmdb",
        "url": "https://download.db-ip.com/free/dbip-country-lite-{year}-{month:02d}.mmdb.gz",
        "label": "GeoIP country",
    },
    "asn": {
        "filename": "dbip-asn-lite.mmdb",
        "url": "https://download.db-ip.com/free/dbip-asn-lite-{year}-{month:02d}.mmdb.gz",
        "label": "ASN",
    },
}

# Kept for callers that read the country database's path directly.
DB_FILENAME = DATABASES["country"]["filename"]
DB_PATH = GEOIP_DIR / DB_FILENAME
ASN_DB_PATH = GEOIP_DIR / DATABASES["asn"]["filename"]


def _path(which: str) -> Path:
    return GEOIP_DIR / DATABASES[which]["filename"]


def _get_download_url(which: str = "country") -> str:
    """The download URL for the current month's database."""
    now = datetime.now(UTC)
    return DATABASES[which]["url"].format(year=now.year, month=now.month)


def get_db_info(which: str = "country") -> dict:
    """Info about an installed database: whether it is there, its size and when it changed."""
    path = _path(which)
    if not path.exists():
        return {"installed": False, "path": str(path), "size_bytes": 0, "last_modified": None}
    stat = path.stat()
    return {
        "installed": True,
        "path": str(path),
        "size_bytes": stat.st_size,
        "last_modified": datetime.fromtimestamp(stat.st_mtime, tz=UTC).isoformat(),
    }


def _install_database(which: str, gz_content: bytes) -> None:
    """Decompress a downloaded .mmdb.gz, check it, and move it into place (blocking)."""
    GEOIP_DIR.mkdir(parents=True, exist_ok=True)
    content = gzip.decompress(gz_content)
    # MMDB files contain the metadata marker near the end
    if b"\xab\xcd\xefMaxMind.com" not in content:
        raise ValueError("Downloaded file is not a valid MaxMindDB database")
    path = _path(which)
    temp = path.with_name(path.name + ".tmp")
    with open(temp, "wb") as f:
        f.write(content)
    # Atomic replace
    shutil.move(str(temp), str(path))


async def update_database(which: str = "country") -> dict:
    """Download and install the latest database; a dict saying how it went."""
    url = _get_download_url(which)
    label = DATABASES[which]["label"]
    logger.info(f"Downloading the {label} database from {url}")
    temp = _path(which).with_name(_path(which).name + ".tmp")

    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=60.0) as client:
            response = await client.get(url)
            response.raise_for_status()

            # Decompressing ~10 MB and writing it is blocking work: off the event loop.
            await asyncio.to_thread(_install_database, which, response.content)

            info = get_db_info(which)
            logger.info(f"{label} database updated ({info['size_bytes']} bytes)")
            return {"status": "success", "message": f"{label} database updated successfully", "source": url, **info}

    except httpx.HTTPStatusError as e:
        temp.unlink(missing_ok=True)
        msg = f"Failed to download the {label} database: HTTP {e.response.status_code}"
        logger.error(msg)
        return {"status": "error", "message": msg}
    except Exception as e:
        temp.unlink(missing_ok=True)
        msg = f"Failed to update the {label} database: {e}"
        logger.error(msg)
        return {"status": "error", "message": msg}


# ── ASN lookups in the API (the proxy does its own, in Lua) ──────────────────────────────────

_asn_reader = None
_asn_reader_mtime: float | None = None


def _asn_db():
    """The ASN database, reopened when a monthly update replaces the file; None if missing."""
    global _asn_reader, _asn_reader_mtime
    try:
        mtime = ASN_DB_PATH.stat().st_mtime
    except OSError:
        return None
    if _asn_reader is None or mtime != _asn_reader_mtime:
        import maxminddb

        try:
            _asn_reader = maxminddb.open_database(str(ASN_DB_PATH))
            _asn_reader_mtime = mtime
        except Exception as e:
            logger.warning(f"Couldn't open the ASN database: {e}")
            return None
    return _asn_reader


def lookup_asn(ip: str) -> tuple[int | None, str | None]:
    """(AS number, network name) for an address, or (None, None) when unknown."""
    reader = _asn_db()
    if reader is None:
        return None, None
    try:
        record = reader.get(ip)
    except ValueError:
        return None, None
    if not isinstance(record, dict):
        return None, None
    number = record.get("autonomous_system_number")
    return (int(number) if number else None), record.get("autonomous_system_organization")


def asn_db_version() -> str | None:
    """When the ASN database last changed (ISO time), so the proxy knows to reopen it."""
    return get_db_info("asn")["last_modified"]
