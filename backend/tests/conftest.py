"""Shared test fixtures for Ghostwire Proxy tests."""

import os
import uuid

import pytest

# Override settings BEFORE importing app modules
os.environ.setdefault("JWT_SECRET", "test-jwt-secret-key-for-testing-only")
os.environ.setdefault("ENCRYPTION_KEY", "test-encryption-key-for-testing-only")
# NOTE: DATABASE_URL is deliberately NOT set from the ambient environment here.
#
# This suite calls Base.metadata.drop_all() after every single test. It used to
# do os.environ.setdefault("DATABASE_URL", <test db>), which only applies when
# the variable is unset — so anywhere it was already set (inside the API
# container, where it points at production) the safe default was silently
# skipped and the tests dropped the live schema. That is what happened on
# 2026-09-08, and almost certainly on 2026-08-16 before that.
#
# The target now comes from its own variable and is validated below.
os.environ.setdefault("REDIS_URL", "redis://localhost:6379")
os.environ.setdefault("BCRYPT_ROUNDS", "4")  # Fast rounds for tests
os.environ.setdefault("BETTER_AUTH_SECRET", "test-better-auth-secret")
os.environ.setdefault("INTERNAL_AUTH_TOKEN", "test-internal-token")


def _default_test_database_url() -> str:
    """The ambient server and credentials, but always the throwaway ghostwire_proxy_test database.

    (No password lives in this file: inside the API container DATABASE_URL already
    has the server's credentials; only the database name is swapped.)
    """
    from urllib.parse import urlsplit, urlunsplit

    ambient = os.environ.get("DATABASE_URL", "postgresql+asyncpg://ghostwire@ghostwire-proxy-postgres:5432/x")
    return urlunsplit(urlsplit(ambient)._replace(path="/ghostwire_proxy_test", query=""))


# Test database URL — a dedicated throwaway database, never the ambient one.
TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL") or _default_test_database_url()

# Hard stop rather than a silent fallback: the cost of getting this wrong is the
# entire database.
_target_db = TEST_DATABASE_URL.rsplit("/", 1)[-1].split("?")[0]
if not _target_db.endswith("_test"):
    raise RuntimeError(
        f"Refusing to run the test suite against database {_target_db!r}.\n"
        "Every test calls Base.metadata.drop_all(), so the target database name "
        "must end in '_test'. Set TEST_DATABASE_URL to a throwaway database."
    )

# Point application code that reads DATABASE_URL at the same throwaway database,
# so nothing under test can reach the real one.
os.environ["DATABASE_URL"] = TEST_DATABASE_URL

# Only now import application code: app.core.database builds its engine (and
# AsyncSessionLocal, used directly by background services) from DATABASE_URL at
# import time, so it must already point at the throwaway database.
from app.core.auth_session import create_session  # noqa: E402
from app.core.database import Base, get_db  # noqa: E402
from app.core.database import engine as app_engine  # noqa: E402
from app.core.security import get_password_hash  # noqa: E402
from app.models.user import User  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine  # noqa: E402

test_engine = create_async_engine(
    TEST_DATABASE_URL,
    pool_size=5,
    max_overflow=10,
    pool_pre_ping=True,
)

TestSessionLocal = async_sessionmaker(
    test_engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


@pytest.fixture(autouse=True)
def _reset_rate_limits():
    """Each test starts with a fresh rate-limit allowance (the limiter is in-memory, per process)."""
    from app.core.rate_limiter import limiter

    limiter.reset()


@pytest.fixture(autouse=True)
async def fresh_cache():
    """A Redis client for this test's event loop, and an empty response cache.

    The shared client otherwise keeps a connection from the previous test's (closed)
    loop; its first call fails and is swallowed, which hid entries cached by earlier
    tests only as long as that first call happened to be the lookup.
    """
    from app.core import redis as redis_module
    from app.core.cache import cache_delete_prefix

    redis_module.redis_client = None
    await cache_delete_prefix("")
    return


@pytest.fixture(autouse=True)
def _reset_in_memory_state():
    """Module-level caches that would otherwise carry one test's rows into the next:
    the domain -> host id and host -> upstream servers maps (each test's hosts get new
    ids), the agent-detection
    settings (a test that switches auto-ban on must not ban IPs in later tests) and the LAN
    gateway list (and any re-roll task it started)."""
    from app.services import agent_detection_service, host_lookup, lan_gateway, traffic_rollup_service, upstream_lookup

    host_lookup.invalidate()
    upstream_lookup.invalidate()
    agent_detection_service._set_current(dict(agent_detection_service.DEFAULTS))
    lan_gateway._set_current([])
    traffic_rollup_service._reroll_task = None
    yield
    host_lookup.invalidate()
    upstream_lookup.invalidate()
    agent_detection_service._set_current(dict(agent_detection_service.DEFAULTS))
    lan_gateway._set_current([])
    traffic_rollup_service._reroll_task = None


async def _build_schema():
    from sqlalchemy.pool import NullPool

    engine = create_async_engine(TEST_DATABASE_URL, poolclass=NullPool)
    async with engine.begin() as conn:
        # A clean schema even if an earlier run was killed half-way.
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    await engine.dispose()


@pytest.fixture(scope="session", autouse=True)
def _schema():
    """Build the schema once per run. Building and dropping every table and index around each
    test was most of the suite's time; emptying the tables (below) gives each test the same
    clean start."""
    import asyncio

    asyncio.run(_build_schema())


# Every table, children first, in one round trip. DELETE rather than TRUNCATE: TRUNCATE gives
# every table new files even when it is empty (about 0.8 s a test for this schema), and most
# tests touch only a few tables. No table uses a sequence, so there is nothing to restart.
# Only ever run against the throwaway *_test database checked above.
_EMPTY_ALL = "".join(f'DELETE FROM "{t.name}";' for t in reversed(Base.metadata.sorted_tables))


@pytest.fixture(autouse=True)
async def setup_database():
    """Each test starts with empty tables."""
    yield
    async with test_engine.begin() as conn:
        raw = await conn.get_raw_connection()
        # asyncpg runs a multi-statement string (no parameters) as one simple query.
        await raw.driver_connection.execute(_EMPTY_ALL)
    # Dispose connections so they don't leak across event loops: the test engine, and the app's
    # own (AsyncSessionLocal, used by background work), whose pooled connections belong to this
    # test's loop and fail in the next one.
    await test_engine.dispose()
    await app_engine.dispose()


@pytest.fixture
async def db_session():
    """Provide a transactional database session for tests."""
    async with TestSessionLocal() as session:
        yield session


@pytest.fixture
async def admin_user(db_session: AsyncSession):
    """Create an admin user for testing."""
    user = User(
        id=str(uuid.uuid4()),
        email="admin@test.com",
        name="Test Admin",
        password_hash=get_password_hash("testpassword123"),
        role="admin",
        is_active=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    return user


@pytest.fixture
async def regular_user(db_session: AsyncSession):
    """Create a regular user for testing."""
    user = User(
        id=str(uuid.uuid4()),
        email="user@test.com",
        name="Test User",
        password_hash=get_password_hash("testpassword123"),
        role="user",
        is_active=True,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    return user


@pytest.fixture
async def inactive_user(db_session: AsyncSession):
    """Create a disabled user for testing."""
    user = User(
        id=str(uuid.uuid4()),
        email="inactive@test.com",
        name="Inactive User",
        password_hash=get_password_hash("testpassword123"),
        role="user",
        is_active=False,
    )
    db_session.add(user)
    await db_session.commit()
    await db_session.refresh(user)
    return user


@pytest.fixture
async def admin_token(db_session: AsyncSession, admin_user: User):
    """A signed-in session (Better Auth) for the admin user; its token works as a Bearer."""
    session = await create_session(db_session, admin_user.id)
    await db_session.commit()
    return session.token


@pytest.fixture
async def user_token(db_session: AsyncSession, regular_user: User):
    """A signed-in session (Better Auth) for a regular user."""
    session = await create_session(db_session, regular_user.id)
    await db_session.commit()
    return session.token


@pytest.fixture
def auth_headers(admin_token: str):
    """Auth headers with admin token."""
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture
def user_auth_headers(user_token: str):
    """Auth headers with regular user token."""
    return {"Authorization": f"Bearer {user_token}"}


async def _override_get_db():
    async with TestSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


@pytest.fixture
async def client():
    """Async HTTP test client with dependency overrides."""
    from app.main import app

    app.dependency_overrides[get_db] = _override_get_db

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as ac:
        yield ac

    app.dependency_overrides.clear()
