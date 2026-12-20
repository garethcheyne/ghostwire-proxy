"""The "Dangerous Executable Extensions" WAF rule: match upload parameters, not every URL.

The File Upload Protection preset's rule matched a dangerous extension anywhere in the
URL, and its list included js, com and pl. The WAF only sees the URL (path and query
string), never an upload's body, so it blocked every JavaScript file a page loads
(/script.js, /_next/static/chunks/*.js) and query strings holding a .com address: on
the first install that applied it, 64 visitors and crawlers (Googlebot among them) were
blocked and then pushed to the firewalls.

The rule now matches a file, upload, attachment, path or dest query parameter whose value
ends in a server-side script or executable extension (?file=shell.php). Copies of the
rule that still hold the old pattern are rewritten (pattern and description); a rule
someone has edited since is left alone, as is whether it is enabled.

Revision ID: 0029
Revises: 0028
"""

import sqlalchemy as sa
from alembic import op

revision = "0029"
down_revision = "0028"
branch_labels = None
depends_on = None

NAME = "Dangerous Executable Extensions"
OLD_PATTERN = '(?i)\\.(php[345s]?|phtml|phar|asp|aspx|ashx|asmx|jsp|jspx|cfm|cgi|pl|py|rb|sh|bash|exe|dll|bat|cmd|com|msi|vbs|vbe|js|ws[cfh]|hta|scr|pif)($|\\?|\\s|%00|;)'
NEW_PATTERN = '(?i)[?&](?:[\\w.\\[\\]-]*[_.\\[-])?(?:files?|upload|attach(?:ment)?|path|dest)(?:name|path)?(?:[_.\\[\\]-][\\w.\\[\\]-]*)?=[^&#]*\\.(?:php[345s]?|phtml|phar|aspx?|ashx|asmx|jspx?|cfm|cgi|exe|dll|bat|cmd|msi|vbs|vbe|ws[cfh]|hta|scr|pif)(?:$|[&#;]|%00|\\x00)'
OLD_DESCRIPTION = 'Blocks uploads with dangerous executable file extensions.'
NEW_DESCRIPTION = 'Blocks a request that names a server-side script or executable in a file, upload, attachment, path or dest parameter (?file=shell.php). The WAF sees the URL, not the upload itself, so the path is not checked: that matched every .js file a page loads.'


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
