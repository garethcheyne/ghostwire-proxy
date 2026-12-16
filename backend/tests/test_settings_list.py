"""GET /api/settings/ must list every row, including ones seeded by raw SQL.

Migration 0023 seeded the agentdef_* settings with an INSERT that left updated_at
NULL (the column has no server default). The list endpoint's response model
required a datetime, so the whole Settings page failed with a 500 until each of
those rows had been saved once.
"""

from app.models.setting import Setting
from sqlalchemy import text


async def test_settings_list_includes_rows_without_updated_at(client, auth_headers, db_session):
    db_session.add(Setting(key="regular_setting", value="1"))
    await db_session.commit()
    await db_session.execute(
        text("INSERT INTO settings (key, value, description) VALUES ('agentdef_tarpit_ms', '1500', 'seeded')")
    )
    await db_session.commit()

    res = await client.get("/api/settings/", headers=auth_headers)

    assert res.status_code == 200, res.text
    rows = {row["key"]: row for row in res.json()}
    assert rows["agentdef_tarpit_ms"]["value"] == "1500"
    assert rows["agentdef_tarpit_ms"]["updated_at"] is None
    assert rows["regular_setting"]["updated_at"] is not None
