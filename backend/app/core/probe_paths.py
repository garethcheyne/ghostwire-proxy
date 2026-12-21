"""Scanner probe paths: what a CDN firewall blocks for every site before it reaches the proxy.

The built-in list is paths no public site serves: secrets (.env, cloud and SSH keys),
version-control folders and database dumps. A request for one is a scanner looking for a
leak, whatever site it names. Admins add their own (a site without WordPress can add
/wp-admin/, say) one per line:

- ``/wp-admin/``: ends in "/", so every path under it (prefix match)
- ``*/.env``: starts with "*", so anywhere in the path (contains)
- ``/xmlrpc.php``: anything else is that exact path

Matching ignores case. The Cloudflare connector writes the list into its "Ghostwire Block"
rule (``cloudflare_clause``) and reads Cloudflare's blocks of these paths back as threat
events (``matches``), so scanners stopped at the edge are still banned.
"""

import re
from dataclasses import dataclass, field

# Anywhere in the path: a scanner tries /.env, /api/.env, /backend/.env.production ...
BUILTIN_CONTAINS = ("/.env", "/.git/", "/.svn/", "/.hg/", "/.aws/", "/.ssh/")
# Paths that start with these.
BUILTIN_PREFIXES: tuple[str, ...] = ()
# Exactly these paths.
BUILTIN_EXACT = (
    "/.ds_store",
    "/.htpasswd",
    "/.npmrc",
    "/.dockercfg",
    "/.docker/config.json",
    "/id_rsa",
    "/id_ed25519",
    "/backup.sql",
    "/dump.sql",
    "/database.sql",
    "/db.sql",
    "/wp-config.php.bak",
    "/wp-config.php~",
    "/actuator/env",
    "/actuator/heapdump",
    "/debug/vars",
    "/phpinfo.php",
)

MAX_EXTRA_PATHS = 100
MAX_PATH_LENGTH = 200
# Cloudflare caps a rule's expression at 4 KB; the probe clause keeps well under half of it,
# leaving room for the list check, the banned networks and an adopted rule's own conditions.
MAX_CLAUSE_LENGTH = 1800

_FIELD = "lower(http.request.uri.path)"
_FORBIDDEN = set('"\\{}()') | {" ", "\t"}


_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def normalise(path: str) -> str:
    """A request path as Cloudflare matches it (URL normalization, "Cloudflare" type): the
    query dropped, percent-escapes of plain characters decoded, backslashes made slashes,
    runs of slashes merged and ``.``/``..`` segments resolved, then lower-cased. Its rule
    blocks ``//xmlrpc.php`` and ``/%2eenv`` as ``/xmlrpc.php`` and ``/.env``, but the event
    it reports carries the raw path, so the blocks are matched on this."""
    p = path.split("?", 1)[0]
    p = re.sub(
        r"%([0-9A-Fa-f]{2})",
        lambda m: chr(int(m.group(1), 16)) if chr(int(m.group(1), 16)) in _UNRESERVED else m.group(0).upper(),
        p,
    )
    p = re.sub(r"/{2,}", "/", p.replace("\\", "/"))
    out: list[str] = []
    segments = p.split("/")
    for n, segment in enumerate(segments):
        last = n == len(segments) - 1
        if segment == ".":
            if last:
                out.append("")
        elif segment == "..":
            if len(out) > 1:
                out.pop()
            if last:
                out.append("")
        else:
            out.append(segment)
    p = "/".join(out)
    return (p if p.startswith("/") else "/" + p).lower()


@dataclass(frozen=True)
class ProbePaths:
    contains: tuple[str, ...] = field(default_factory=tuple)
    prefixes: tuple[str, ...] = field(default_factory=tuple)
    exact: tuple[str, ...] = field(default_factory=tuple)

    def matches(self, path: str | None) -> bool:
        """Whether a request path is one of these probes, as Cloudflare would match it."""
        if not path:
            return False
        p = normalise(path)
        return p in self.exact or any(p.startswith(x) for x in self.prefixes) or any(x in p for x in self.contains)

    def cloudflare_clause(self) -> str:
        """These paths as one Cloudflare rule condition, e.g. ``(lower(...) contains "/.env" or ...)``."""
        terms = [f'{_FIELD} contains "{c}"' for c in self.contains]
        terms += [f'starts_with({_FIELD}, "{p}")' for p in self.prefixes]
        if self.exact:
            quoted = " ".join('"' + e + '"' for e in self.exact)
            terms.append(_FIELD + " in {" + quoted + "}")
        return f"({' or '.join(terms)})" if terms else ""


def parse_line(line: str) -> tuple[str, str] | None:
    """One admin entry as (kind, path), kind "contains", "prefix" or "exact"; None for a blank
    line or a comment. Raises ValueError for a path Cloudflare can't take."""
    entry = line.strip()
    if not entry or entry.startswith("#"):
        return None
    kind, path = ("contains", entry[1:]) if entry.startswith("*") else ("exact", entry)
    path = path.lower()
    if not path.startswith("/"):
        raise ValueError(f"'{entry}': a path starts with / (or */ for anywhere in the path)")
    if len(path) > MAX_PATH_LENGTH:
        raise ValueError(f"'{entry[:40]}...': longer than {MAX_PATH_LENGTH} characters")
    if any(ch in _FORBIDDEN for ch in path) or "?" in path or "*" in path:
        raise ValueError(f"'{entry}': spaces, quotes, brackets, backslashes, ? and * can't be used in a path")
    if kind == "exact" and path.endswith("/") and len(path) > 1:
        kind = "prefix"
    if path == "/":
        raise ValueError("'/' would block every page")
    return kind, path


def parse_extra(text: str | None) -> ProbePaths:
    """An admin's extra paths (one per line, see the module doc). Raises ValueError."""
    contains: list[str] = []
    prefixes: list[str] = []
    exact: list[str] = []
    for line in (text or "").splitlines():
        parsed = parse_line(line)
        if parsed is None:
            continue
        kind, path = parsed
        target = contains if kind == "contains" else prefixes if kind == "prefix" else exact
        if path not in target:
            target.append(path)
    if len(contains) + len(prefixes) + len(exact) > MAX_EXTRA_PATHS:
        raise ValueError(f"At most {MAX_EXTRA_PATHS} extra paths")
    return ProbePaths(tuple(contains), tuple(prefixes), tuple(exact))


def probe_paths(extra: str | None = None) -> ProbePaths:
    """The built-in list plus an admin's extra paths (invalid lines are skipped here: they were
    refused when saved, so one can only come from an older version or a hand-edited row)."""
    contains, prefixes, exact = list(BUILTIN_CONTAINS), list(BUILTIN_PREFIXES), list(BUILTIN_EXACT)
    for line in (extra or "").splitlines():
        try:
            parsed = parse_line(line)
        except ValueError:
            continue
        if parsed is None:
            continue
        kind, path = parsed
        target = contains if kind == "contains" else prefixes if kind == "prefix" else exact
        if path not in target:
            target.append(path)
    # A path a "contains" entry already covers adds nothing to the rule.
    prefixes = [p for p in prefixes if not any(c in p for c in contains)]
    exact = [e for e in exact if not any(c in e for c in contains) and not any(e.startswith(p) for p in prefixes)]
    return ProbePaths(tuple(contains), tuple(prefixes), tuple(exact))


def validate_extra(text: str | None) -> str | None:
    """The extra paths cleaned up (one per line), or None when there are none. Raises ValueError
    for a bad line, too many paths, or a list too long for a Cloudflare rule."""
    parsed = parse_extra(text)
    lines = [f"*{c}" for c in parsed.contains] + list(parsed.prefixes) + list(parsed.exact)
    if len(probe_paths("\n".join(lines)).cloudflare_clause()) > MAX_CLAUSE_LENGTH:
        raise ValueError(
            "Too many extra paths for one Cloudflare rule: remove some, or use */ entries that cover several"
        )
    return "\n".join(lines) or None
