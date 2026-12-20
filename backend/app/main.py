import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi.errors import RateLimitExceeded
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from app.api import router as api_router
from app.core import ghostwire_telemetry
from app.core.client_ip import TrustedProxyMiddleware
from app.core.config import settings
from app.core.database import engine
from app.core.rate_limiter import limiter, rate_limit_exceeded_handler
from app.core.redis import close_redis
from app.core.version import APP_VERSION
from app.services import ghostwire_analytics

# Configure logging
logging.basicConfig(
    level=getattr(logging, settings.log_level.upper()), format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

ADMIN_PROXY_TAG = "ghostwire-admin-ui"


async def _auto_provision_admin_proxy():
    """
    If NEXTAUTH_URL contains an FQDN (not an IP / localhost), automatically
    create a proxy host that routes that domain to the admin UI container
    and request a Let's Encrypt certificate for it.

    This makes the admin panel accessible via https://fqdn instead of
    requiring direct IP:port access.
    """
    import ipaddress
    from urllib.parse import urlparse

    from sqlalchemy import select

    from app.core.database import AsyncSessionLocal
    from app.models.certificate import Certificate
    from app.models.proxy_host import ProxyHost
    from app.services.certificate_service import request_letsencrypt_certificate
    from app.services.openresty_service import generate_all_configs, reload_nginx

    nextauth_url = os.environ.get("NEXTAUTH_URL", "")
    if not nextauth_url:
        return

    parsed = urlparse(nextauth_url)
    hostname = parsed.hostname or ""

    if not hostname:
        return

    # Skip if it's an IP address or localhost
    try:
        ipaddress.ip_address(hostname)
        logger.debug("NEXTAUTH_URL is an IP address — skipping admin proxy auto-provision")
        return
    except ValueError:
        pass  # Not an IP — good, it's probably an FQDN

    if hostname in ("localhost", "127.0.0.1", "::1"):
        return

    logger.info(f"NEXTAUTH_URL has FQDN '{hostname}' — checking admin proxy auto-provision...")

    async with AsyncSessionLocal() as db:
        try:
            # Check if a proxy host already exists for this domain
            result = await db.execute(select(ProxyHost))
            all_hosts = result.scalars().all()

            for host in all_hosts:
                domains = host.domain_names or []
                if hostname in domains:
                    logger.info(f"Proxy host already exists for '{hostname}' (id={host.id}) — skipping")
                    return

            # Create Let's Encrypt certificate
            le_email = os.environ.get("LETSENCRYPT_EMAIL", "")
            if not le_email:
                logger.warning("No LETSENCRYPT_EMAIL set — cannot auto-provision SSL cert for admin UI")
                logger.info(f"Creating admin proxy host for '{hostname}' without SSL")
                # Create HTTP-only proxy host
                host = ProxyHost(
                    domain_names=[hostname],
                    forward_scheme="http",
                    forward_host="ghostwire-proxy-ui",
                    forward_port=3000,
                    ssl_enabled=False,
                    websockets_support=True,
                    block_exploits=True,
                    enabled=True,
                    advanced_config=f"# Auto-provisioned admin UI proxy ({ADMIN_PROXY_TAG})",
                )
                db.add(host)
                await db.commit()
                await generate_all_configs(db)
                reload_nginx()
                logger.info(f"Auto-provisioned HTTP proxy host for admin UI at http://{hostname}")
                return

            # Create certificate record first
            cert = Certificate(
                name=f"Admin UI - {hostname}",
                domain_names=[hostname],
                is_letsencrypt=True,
                letsencrypt_email=le_email,
                auto_renew=True,
                status="pending",
            )
            db.add(cert)
            await db.commit()
            await db.refresh(cert)

            # Create proxy host (initially HTTP-only so ACME challenge works)
            host = ProxyHost(
                domain_names=[hostname],
                forward_scheme="http",
                forward_host="ghostwire-proxy-ui",
                forward_port=3000,
                ssl_enabled=False,
                websockets_support=True,
                block_exploits=True,
                enabled=True,
                advanced_config=f"# Auto-provisioned admin UI proxy ({ADMIN_PROXY_TAG})",
            )
            db.add(host)
            await db.commit()
            await db.refresh(host)

            # Generate HTTP config so nginx can serve ACME challenge
            await generate_all_configs(db)
            reload_nginx()
            logger.info(f"Created HTTP proxy host for '{hostname}' — requesting Let's Encrypt cert...")

            # Request Let's Encrypt certificate
            success, message = await request_letsencrypt_certificate(db, cert.id)

            if success:
                await db.refresh(cert)
                # Enable SSL on the proxy host
                host.ssl_enabled = True
                host.ssl_force = True
                host.http2_support = True
                host.hsts_enabled = True
                host.certificate_id = cert.id
                await db.commit()

                # Regenerate with SSL
                await generate_all_configs(db)
                reload_nginx()
                logger.info(f"Auto-provisioned HTTPS proxy host for admin UI at https://{hostname}")
            else:
                logger.warning(f"Let's Encrypt cert request failed: {message}")
                logger.info(f"Admin UI accessible via HTTP at http://{hostname} — retry cert via UI later")

        except Exception as e:
            logger.error(f"Admin proxy auto-provision failed: {e}")
            # Non-fatal — admin UI still accessible via IP:88


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    logger.info("Starting Ghostwire Proxy API...")

    # Ensure data directories exist
    os.makedirs(settings.nginx_config_path, exist_ok=True)
    os.makedirs(settings.certificates_path, exist_ok=True)

    # Database migrations are handled by Alembic in entrypoint.sh
    # (alembic upgrade head runs before the app starts)
    logger.info("Database migrations handled by Alembic via entrypoint")

    # Check if setup is required
    from sqlalchemy import func, select

    from app.core.database import AsyncSessionLocal
    from app.models.user import User

    async with AsyncSessionLocal() as session:
        result = await session.execute(select(func.count(User.id)))
        count = result.scalar() or 0

        if count == 0:
            logger.info("No users found - initial setup required at /auth/login")
        else:
            logger.info(f"Found {count} users in database")

    # Auto-provision admin UI proxy host + SSL cert if NEXTAUTH_URL is an FQDN
    await _auto_provision_admin_proxy()

    # The fallback certificate anyone gets for an unknown hostname: replace one from an older
    # install that names the software, and have nginx pick it up straight away.
    try:
        from app.services.openresty_service import ensure_default_certificate, reload_nginx

        if await asyncio.to_thread(ensure_default_certificate):
            reload_nginx()
    except Exception as e:
        logger.warning(f"Could not check the default certificate: {e}")

    # Settings the background loops, the Lua config endpoints and the traffic queries read from
    # memory: loaded once here, then kept fresh by app.background.settings_refresh.
    from app.services import agent_detection_service, lan_gateway

    await ghostwire_analytics.refresh()
    await agent_detection_service.refresh()
    await lan_gateway.refresh()

    # The background loops (app/background/): firewall pushes, backups, roll-ups and the rest.
    from app import background

    tasks = background.start()

    yield

    await background.stop(tasks)

    # Shutdown
    logger.info("Shutting down Ghostwire Proxy API...")
    await close_redis()
    await engine.dispose()
    ghostwire_telemetry.shutdown()


app = FastAPI(
    title="Ghostwire Proxy API",
    description="Reverse Proxy Management API",
    version=APP_VERSION,
    lifespan=lifespan,
    redirect_slashes=True,
)

# Rate limiter
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    # Pagination totals travel in this header; without exposing it the browser
    # cannot read it on a genuinely cross-origin request.
    expose_headers=["X-Total-Count"],
)


# Security headers middleware


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        # Remove server identification headers
        if "server" in response.headers:
            del response.headers["server"]
        return response


app.add_middleware(SecurityHeadersMiddleware)

# Outermost: decide the real client address and scheme before anything else
# (rate limits, audit logs, redirects) looks at them. Only trusted proxies'
# X-Forwarded-* headers count (TRUSTED_PROXIES, see app/core/client_ip.py).

app.add_middleware(TrustedProxyMiddleware)


class UntracedInternalRoutes:
    """/api/internal/* is machine traffic inside the stack: OpenResty posts a traffic log for every
    proxied request and asks about auth-wall sessions, rules and blocks. Monitoring leaves it out
    (no spans, no metrics, no database spans under it), so its volume never scales with proxied
    traffic and nothing is added to that path. Per-host traffic is the Proxy's own analytics."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope.get("path", "").startswith("/api/internal/"):
            with ghostwire_telemetry.suppress_instrumentation():
                await self.app(scope, receive, send)
            return
        await self.app(scope, receive, send)


app.add_middleware(UntracedInternalRoutes)

# System monitoring with Ghostwire Analytics (ghostwire-suite/docs/analytics-reporting.md): off by
# default, switched on and pointed at a site on the Settings page. Nothing is sent while it's off.
ghostwire_telemetry.setup(
    ghostwire_analytics.get_config,
    service_name="api",
    service_namespace="ghostwire-proxy",
    service_version=APP_VERSION,
    app=app,
    sqlalchemy_engine=engine,
    ignored_paths=[*ghostwire_telemetry.IGNORED_PATHS, "/api/internal/"],
)


@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": "ghostwire-proxy-api"}


@app.get("/version")
async def get_version():
    """Get application version information."""
    return {
        "version": APP_VERSION,
        "service": "ghostwire-proxy-api",
    }


# Include API routes
app.include_router(api_router, prefix="/api")

# The stack's OpenTelemetry Collector (ghostwire-proxy-otel) sends container and host metrics here,
# and this forwards them with the Analytics URL and key from Settings. Only from private addresses
# (the Docker network), and a 404 while monitoring is off. It's not under /api, so the admin UI's
# rewrites never reach it.
app.include_router(ghostwire_telemetry.make_otlp_relay_router(ghostwire_analytics.get_config))
