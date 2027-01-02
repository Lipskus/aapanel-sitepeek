"""SitePeek 0.1.0. Pure discovery over synthetic, pre-scoped vhost snippets."""
import re
from collections import Counter

VERSION = "0.1.0"
DIRECTIVES = {"Nginx": "access_log", "Apache": "customlog", "OpenLiteSpeed": "accesslog"}
PATTERNS = {
    "Nginx": r'access_log\s+(/www/wwwlogs/[\w.-]+)(?:\s+combined)?;',
    "Apache": r'CustomLog\s+"(/www/wwwlogs/[\w.-]+)"\s+combined',
    "OpenLiteSpeed": r'accesslog\s+(/www/wwwlogs/[\w.-]+)\s*\{',
}


def _source(server, snippet):
    pattern = PATTERNS.get(server)
    if not pattern or not isinstance(snippet, str) or len(snippet) > 4096:
        return None, "Unsupported"
    lines = [line.strip() for line in snippet.splitlines() if line.strip()]
    directives = [line for line in lines if line.split()[0].lower() ==
                  DIRECTIVES[server]]
    if not directives or directives == ["access_log off;"]:
        return None, "Unavailable"
    if len(directives) != 1:
        return None, "Ambiguous"
    match = re.fullmatch(pattern, directives[0], re.ASCII)
    if not match or match[1].split('/')[-1] in ('.', '..'):
        return None, "Unsupported"
    if server == "OpenLiteSpeed":
        if lines != [directives[0], "useServer 0", "logFormat " + OLS_FORMAT, "}"]:
            return match[1], "Unsupported"
    return match[1], "Candidate"


OLS_FORMAT = """'%{X-Forwarded-For}i %h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"'"""


def discover(inventory, *, admin, build):
    """Simulated access and version gates. No panel authentication here."""
    if admin is not True:
        return {"error": "Access denied"}
    if build != VERSION:
        return {"error": "Reload SitePeek"}
    if not isinstance(inventory, list) or len(inventory) > 500:
        return {"error": "Invalid inventory"}
    rows, owners = [], Counter()
    for item in inventory:
        if not isinstance(item, dict):
            return {"error": "Invalid inventory"}
        server = item.get("server")
        if not isinstance(server, str) or server not in PATTERNS:
            server = "Unknown"
        path, state = _source(server, item.get("snippet"))
        if path:
            owners[path] += 1
        php = item.get("php")
        if php not in ("PHP-FPM", "LSAPI", "Static", "Proxy"):
            php = "Unknown"
        status = "Not applicable" if php in ("Static", "Proxy", "LSAPI") else "Unavailable"
        if php == "PHP-FPM" and item.get("full_status") is True:
            status = "Pool only"
        rows.append((path, dict(site=f"Site-{len(rows)+1:02d}", server=server,
                                traffic=state, runtime=php, fpm=status)))
    uncertain = any(key is None and row["traffic"] in ("Unsupported", "Ambiguous")
                    for key, row in rows)
    for path, row in rows:
        if path and owners[path] > 1:
            row["traffic"] = "Shared"
        elif row["traffic"] == "Candidate" and uncertain:
            row["traffic"] = "Ownership unverified"
    return {"sites": [row for _, row in rows]}
