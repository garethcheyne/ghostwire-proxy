"""The "Admin Panel Enumeration" WAF rule: leave /login and /dashboard alone.

The Scanner Detection preset's rule logs /login and /dashboard as admin-panel probing,
but they are where most self-hosted apps sign in and land (Overseerr, Radarr, Sonarr,
Ghostwire Analytics). Each hit still raises the visitor's threat score, so a few reloads
of a sign-in page warned and then temp-blocked real users. Scanners that try them also
hit the honeypots, which still catch them.

Copies of the rule that still hold the old pattern are rewritten (pattern and
description); a rule someone has edited since is left alone, as is whether it is enabled.

Revision ID: 0030
Revises: 0029
"""

import sqlalchemy as sa
from alembic import op

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None

NAME = "Admin Panel Enumeration"
OLD_PATTERN = '(?i)(/admin/?$|/login/?$|/dashboard/?$|/panel/?$|/console/?$|/manager/?$|/cpanel|/webmail|/portal/?$|/backend/?$)'
NEW_PATTERN = '(?i)(/admin/?$|/panel/?$|/console/?$|/manager/?$|/cpanel|/webmail|/portal/?$|/backend/?$)'
OLD_DESCRIPTION = 'Logs attempts to find common admin panel URLs. Set to log since these may be legitimate paths.'
NEW_DESCRIPTION = "Logs attempts to find common admin panel URLs. Set to log since these may be legitimate paths. /login and /dashboard are left out: most self-hosted apps sign in and land there, and each hit raises the visitor's score."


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
        {"name": NAME, "to_pattern": to_pattern, "from_description": from_description, "to_description": to_description},
    )


def upgrade() -> None:
    _rewrite(OLD_PATTERN, NEW_PATTERN, OLD_DESCRIPTION, NEW_DESCRIPTION)


def downgrade() -> None:
    _rewrite(NEW_PATTERN, OLD_PATTERN, NEW_DESCRIPTION, OLD_DESCRIPTION)
