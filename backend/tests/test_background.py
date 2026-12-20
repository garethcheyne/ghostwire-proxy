"""app.background: every loop is started with the API and stopped with it."""

import asyncio
import inspect

import pytest
from app import background
from app.background import backups, data, security, settings_refresh, system

MODULES = (backups, data, security, settings_refresh, system)


def test_every_loop_is_started():
    defined = {
        f"{m.__name__}.{name}"
        for m in MODULES
        for name, fn in vars(m).items()
        if name.endswith("_loop") and inspect.iscoroutinefunction(fn) and fn.__module__ == m.__name__
    }
    started = {f"{fn.__module__}.{fn.__name__}" for fn, _ in background.LOOPS}
    assert defined == started
    assert len(started) == len(background.LOOPS)  # none listed twice


@pytest.mark.asyncio
async def test_start_and_stop(monkeypatch):
    running = set()

    def fake(name):
        async def loop():
            running.add(name)
            try:
                await asyncio.sleep(3600)
            finally:
                running.discard(name)

        loop.__name__ = name
        return loop

    monkeypatch.setattr(background, "LOOPS", tuple((fake(fn.__name__), msg) for fn, msg in background.LOOPS))
    tasks = background.start()
    await asyncio.sleep(0)
    assert len(running) == len(tasks) == len(background.LOOPS)
    await background.stop(tasks)
    assert not running and all(t.done() for t in tasks)
