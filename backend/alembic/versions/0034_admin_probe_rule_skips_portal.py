"""The "Admin Panel Enumeration" WAF rule: leave /portal alone too.

Like /login, /dashboard (0030) and /panel (0032), /portal is a real page on self-hosted
apps. The pattern matches the end of any path, so two visits to an app's own
/developers/portal scored 20 and temp-blocked the visitor on every host.

Copies of the rule that still hold the 0032 pattern are rewritten (pattern and
description); a rule someone has edited since is left alone, as is whether it is enabled.

Revision ID: 0034
Revises: 0033
"""

import sqlalchemy as sa
from alembic import op

revision = "0034"
down_revision = "0033"
branch_labels = None
depends_on = None

NAME = "Admin Panel Enumeration"
OLD_PATTERN = '(?i)(/admin/?$|/console/?$|/manager/?$|/cpanel|/webmail|/portal/?$|/backend/?$)'
NEW_PATTERN = '(?i)(/admin/?$|/console/?$|/manager/?$|/cpanel|/webmail|/backend/?$)'
OLD_DESCRIPTION = "Logs attempts to find common admin panel URLs. Set to log since these may be legitimate paths. /login, /dashboard and /panel are left out: they are real sign-in, landing and app pages on self-hosted apps, and each hit raises the visitor's score."
NEW_DESCRIPTION = "Logs attempts to find common admin panel URLs. Set to log since these may be legitimate paths. /login, /dashboard, /panel and /portal are left out: they are real sign-in, landing and app pages on self-hosted apps, and each hit raises the visitor's score."


def _rewrite(from_pattern: str, to_pattern: str, from_description: str, to_description: str) -> None:
    bind = op.get_bind()
    bind.execute(
        sa.text("UPDATE waf_rules SET pattern = :to_pattern WHERE name = :name AND pattern = :from_pattern"),
        {"name": NAME, "from_pattern": from_pattern, "to_pattern": to_pattern},
    )
    bind.execute(
        sa.text(
            "UPDATE waf_rules SET description = :to_description"
            " WHERE name = :name AND pattern = :to_pattern AND description = :from_description"
        ),
        {
            "name": NAME,
            "to_pattern": to_pattern,
            "from_description": from_description,
            "to_description": to_description,
        },
    )


def upgrade() -> None:
    _rewrite(OLD_PATTERN, NEW_PATTERN, OLD_DESCRIPTION, NEW_DESCRIPTION)


def downgrade() -> None:
    _rewrite(NEW_PATTERN, OLD_PATTERN, NEW_DESCRIPTION, OLD_DESCRIPTION)
