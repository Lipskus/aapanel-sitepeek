# SPDX-License-Identifier: MPL-2.0
"""One bounded read of aaPanel's local site registry."""
from datetime import datetime, timezone
import time
import json
import socket
import struct
import os
import re
from functools import lru_cache
import sqlite3
import stat
from collections import Counter
from contextlib import closing
from pathlib import Path

NAME = "sitepeek"
VERSION = "0.9.3"
PANEL = Path("/www/server/panel")
SITE_LIMIT = 500
DOMAIN_LIMIT = 5000
STACKS = ("nginx", "apache", "openlitespeed")


def regular(path):
    # Inspect metadata only. Reject links anywhere below the trusted panel.
    for parent in path.parents:
        if parent == PANEL:
            break
        if not stat.S_ISDIR(parent.lstat().st_mode):
            raise ValueError()
    return stat.S_ISREG(path.lstat().st_mode)


def stack_for(name):
    if (not isinstance(name, str) or len(name) > 240 or ".." in name
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", name)):
        return "unknown"
    found = []
    for stack in STACKS:
        folder = PANEL / "vhost" / stack
        try:
            if not regular(folder / (name + ".conf")):
                return "unknown"
            found.append(stack)
            if stack == "openlitespeed" and not regular(folder / "detail" / (name + ".conf")):
                return "unknown"
        except FileNotFoundError:
            if stack in found:
                return "unknown"
        except (OSError, ValueError):
            return "unknown"
    return found[0] if len(found) == 1 else "ambiguous" if found else "unknown"


def registry():
    path = PANEL / "data" / "default.db"
    if not regular(path) or path.lstat().st_nlink != 1:
        raise ValueError()
    # Do not open a WAL database through SQLite, even in read-only mode.
    with path.open("rb") as stream:
        header = stream.read(20)
        if len(header) != 20 or header[18:] != b"\x01\x01":
            raise ValueError()
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0.2)) as db:
        # Do not charge a busy sibling request against the SQLite CPU budget.
        cpu_limit = time.thread_time() + 0.5
        deadline = time.monotonic() + 2.0
        db.set_progress_handler(lambda: int(time.thread_time() > cpu_limit
                                            or time.monotonic() > deadline), 1000)
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA temp_store=MEMORY")
        if db.execute("PRAGMA journal_mode").fetchone()[0] == "wal":
            raise ValueError()
        db.execute("BEGIN")
        if db.execute("SELECT count(*) FROM sqlite_master WHERE type='table' "
                      "AND name IN ('sites','domain')").fetchone()[0] != 2:
            raise ValueError()
        rows = db.execute("SELECT id,substr(name,1,241),substr(path,1,4097),substr(status,1,2) "
                          "FROM sites ORDER BY id LIMIT ?", (SITE_LIMIT + 1,)).fetchall()
        bindings = db.execute("SELECT pid,substr(name,1,254) FROM domain LIMIT ?",
                              (DOMAIN_LIMIT + 1,)).fetchall()
    if len(rows) > SITE_LIMIT or len(bindings) > DOMAIN_LIMIT:
        raise OverflowError()
    return rows, bindings



LOGS = Path("/www/wwwlogs")
CONFIG_LIMIT = 32768
TAIL = 128 * 1024
TOTAL = 8 * 1024 * 1024
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
OLS = """'%{X-Forwarded-For}i %h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"'"""
SUFFIX = {"nginx": ".log", "apache": "-access_log", "openlitespeed": "_ols.access_log"}


def snapshot(path, limit, tail=False):
    """Walk fixed absolute paths without following links. Pin the inode before reading."""
    flags = os.O_PATH | os.O_NOFOLLOW
    fd = os.open("/", flags | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            if part in (".", ".."):
                raise ValueError()
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
            raise ValueError()
        if not tail and meta.st_size > limit:
            raise ValueError()
        offset = max(meta.st_size - limit, 0)
        with open(f"/proc/self/fd/{fd}", "rb", buffering=0) as stream:
            raw = os.pread(stream.fileno(), meta.st_size - offset, offset)
        after = path.lstat()
        if (len(raw) != meta.st_size - offset or not os.path.samestat(meta, after)
                or after.st_size < meta.st_size or (not tail and after.st_mtime_ns != meta.st_mtime_ns)):
            raise ValueError()
        return raw, bool(offset), meta
    finally:
        os.close(fd)


def nginx_exclusion(line):
    """Allow a narrow compact location form. Never discard an active sink."""
    return re.fullmatch(
        r"location\s+(?:(?:=|\^~|~\*?)\s+)?/[a-zA-Z0-9_./-]*\s*\{\s*"
        r"(?:return\s+\d{3}\s*;\s*)?access_log\s+off\s*;\s*"
        r"(?:return\s+\d{3}\s*;\s*)?\}", line)


# Match the fixed grammar once. Compare the captured target literally so that
# neither the regex cache nor its compilation cost grows with the site count.
LOG_DIRECTIVES = {
    "nginx": re.compile(r'access_log\s+("?)(/www/wwwlogs/[A-Za-z0-9_.-]+)\1(?:\s+combined)?\s*;'),
    "apache": re.compile(r'(?i:CustomLog)\s+("?)(/www/wwwlogs/[A-Za-z0-9_.-]+)\1\s+combined'),
    "openlitespeed": re.compile(r'(?i:accesslog)\s+()(/www/wwwlogs/[A-Za-z0-9_.-]+)\s*\{'),
}


def source(name, stack):
    if stack not in STACKS:
        return None, "unverified", set(), False
    folder = PANEL / "vhost" / stack
    if stack == "openlitespeed":
        folder /= "detail"
    raw, _, _ = snapshot(folder / (name + ".conf"), CONFIG_LIMIT)
    text = raw.decode("utf-8").replace("$VH_NAME_ols.access_log", name + SUFFIX["openlitespeed"])
    lines = [s.strip() for s in text.splitlines() if not s.lstrip().startswith("#")]
    text = "\n".join(lines)
    proxy = bool(re.search(r"(?im)^\s*(?:proxy_pass|proxypass(?:match)?|type\s+proxy)\b", text))
    refs = set(re.findall(r'/www/wwwlogs/([a-zA-Z0-9_.-]+)', text))
    filename = name + SUFFIX[stack]
    directive = {"nginx": "access_log", "apache": "customlog", "openlitespeed": "accesslog"}[stack]
    found = [s for s in lines if re.search(r"(?i)(?:^|[;{}])\s*" + directive + r"\b", s)]
    active = [s for s in found if not (stack == "nginx" and (
        re.fullmatch(r"access_log\s+off\s*;", s) or nginx_exclusion(s)))]
    if not active:
        return None, "disabled" if found else "unavailable", refs, proxy
    match = LOG_DIRECTIVES[stack].fullmatch(active[0]) if len(active) == 1 else None
    if not match or match[2] != "/www/wwwlogs/" + filename:
        return None, "unsupported", refs, proxy
    if stack == "openlitespeed":
        block = text.split(active[0], 1)[1].split("\n}", 1)
        fields = [s.split(None, 1) for s in block[0].splitlines() if s.strip()]
        if (len(block) != 2 or [x[1:] for x in fields if x[0] == "useServer"] != [["0"]]
                or [x[1:] for x in fields if x[0] == "logFormat"] != [[OLS]]):
            return None, "unsupported", refs, proxy
    return filename, "candidate", refs, proxy


# Only numerical evidence survives parsing. Reject nonstandard prefixes and long records.
ENTRY_PREFIX = (
    rb'\S+ \S+ \S+ \[(\d\d)/([A-Za-z]{3})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)(\d\d)\] '
)
PLAIN_ENTRY = re.compile(ENTRY_PREFIX + rb'"([^"]*)" ([1-5]\d\d) (-|\d{1,12}) "[^"]*" "([^"]*)"')
ENTRY = re.compile(ENTRY_PREFIX +
    rb'"((?:[^"\\]|\\.)*)" ([1-5]\d\d) (-|\d{1,12}) "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)"'
)


def log_epoch(day, mon, year, h, m, s, sign, oh, om):
    if int(oh) > 23 or int(om) > 59:
        raise ValueError()
    local = datetime(int(year), MONTHS.index(mon.decode()) + 1, int(day),
                     int(h), int(m), int(s), tzinfo=timezone.utc)
    offset = (int(oh) * 60 + int(om)) * (1 if sign == b"+" else -1)
    return int(local.timestamp()) - offset * 60


def record(line, ols, grouped=False, epoch_of=log_epoch, hints=True, dashboard=False):
    if len(line) > 8192:
        raise ValueError()
    if ols:
        if line.startswith(b"'") and line.endswith(b"'"):
            line = line[1:-1]
        prefix, sep, rest = line.partition(b" [")
        parts = prefix.rsplit(b" ", 3)
        if not sep or len(parts) != 4 or not re.fullmatch(rb"[a-fA-F0-9.,: -]+", parts[0]):
            raise ValueError()
        line = b" ".join(parts[1:]) + b" [" + rest
    match = (ENTRY if b"\\" in line else PLAIN_ENTRY).fullmatch(line)
    if not match:
        raise ValueError()
    day, mon, year, h, m, s, sign, oh, om, request, code, size, agent = match.groups()
    basic = epoch_of(day, mon, year, h, m, s, sign, oh, om), int(code), 0 if size == b"-" else int(size)
    if grouped:
        # The dashboard keeps only four WordPress route groups. History needs
        # the full classifier and agent hints for every request.
        if dashboard and not hints and b" /wp-" not in request and b" /xmlrpc.php" not in request:
            return (*basic, "Other", False)
        return (*basic, endpoint_group(request), hints and bool(AGENT_HINT.search(agent)))
    return basic


def sample(filename, stack, now, buckets=None):
    records = {}
    failures = Counter()
    codes, minutes, routes = Counter(), Counter(), Counter()
    size = skipped = 0
    cut = False
    seen = []
    epoch_of = lru_cache(maxsize=256)(log_epoch)
    earliest = (now // 60 - 59) * 60
    for suffix in ("", ".1"):
        path = LOGS / (filename + suffix)
        try:
            raw, truncated, meta = snapshot(path, TAIL, tail=True)
        except FileNotFoundError:
            if suffix:
                break
            raise
        seen.append((path, meta))
        lines = raw.split(b"\n")
        cut |= truncated or bool(lines[-1]) or len(lines) > 4097 + int(truncated)
        # A burst may contain identical adjacent records. Parse once per run,
        # counting every occurrence, even rejected lines. Never retain a line
        # beyond the current bounded slice or merge across a rotation.
        index = int(truncated)
        end = min(len(lines) - 1, index + 4096)
        while index < end:
            line = lines[index]
            start = index
            index += 1
            while index < end and lines[index] == line:
                index += 1
            count = index - start
            try:
                epoch, code, amount, group, _ = record(line, stack == "openlitespeed", True, epoch_of, hints=False, dashboard=True)
            except (ValueError, OverflowError):
                skipped += count
                continue
            if earliest <= epoch <= now:
                if group in ("XML-RPC", "WordPress cron", "WordPress REST", "WordPress AJAX"):
                    routes[group] += count
                codes[code] += count
                if code in (500, 502, 503, 504):
                    failures[(epoch // 60, code)] += count
                minutes[epoch // 60] += count
                size += amount * count
                point = records.setdefault(epoch // 60, [0, 0, 0, 0])
                point[0] += count
                point[1] += count * (code >= 500)
                point[2] += count * (code == 499)
    for path, meta in seen:
        current = path.lstat()
        if not os.path.samestat(meta, current) or current.st_size < meta.st_size:
            raise ValueError()
    if buckets is not None:
        buckets.update(records)
    count = sum(codes.values())
    peak = min(minutes, key=lambda key: (-minutes[key], key)) if minutes else None
    # 499 already has its own column in the sparse series.
    # Limit specific server errors to 4 codes × 60 minutes per sampled site.
    extra = {"status_minutes": [[minute * 60, status, value]
                                for (minute, status), value in sorted(failures.items())]} if failures else {}
    if routes:
        extra["wp_routes"] = dict(routes)
    return dict(**extra, state="partial" if cut or skipped else "observed" if count else "no observations",
                requests=count, body_bytes=size, statuses=dict(sorted(codes.items())),
                peak=minutes[peak], peak_utc=peak * 60 if peak is not None else None,
                observed_minutes=len(minutes), skipped=skipped, truncated=cut, files=len(seen))


def log_sources(rows, sites):
    sources, owners = [], Counter()
    for row, site in zip(rows, sites):
        try:
            item = source(row[1], site["stack"])
        except (OSError, ValueError):
            item = None, "unverified", set(), False
        sources.append(item)
        owners.update(item[2])
    return sources, owners


def traffic(rows, sites, now, timeline=None):
    sources, owners = log_sources(rows, sites)
    remaining = TOTAL
    for site, (filename, state, refs, proxy) in zip(sites, sources):
        report = {"state": state}
        if filename:
            if owners[filename] != 1 or owners[filename + ".1"]:
                report["state"] = "shared"
            elif remaining < 2 * TAIL:
                report["state"] = "budget"
            else:
                remaining -= 2 * TAIL
                try:
                    buckets = timeline.setdefault(site["site"], {}) if timeline is not None else None
                    report = sample(filename, site["stack"], now, buckets)
                except (ValueError, OSError) as exc:
                    report.update(state="unavailable", reason=source_reason(exc))
        site["traffic"] = dict(report, proxy_hint=proxy)



PHP_HOME = Path("/www/server/php")
PHP_VERSIONS = ("56", "70", "71", "72", "73", "74", "80", "81", "82", "83", "84", "85")
OBSERVE_PHP = False
STATUS_LIMIT = 256 * 1024


def endpoint(version, text):
    """Only a single explicit, local, standard status endpoint qualifies."""
    if version not in PHP_VERSIONS:
        return None
    lines = [line.strip() for line in text.splitlines()
             if not line.lstrip().startswith((";", "#"))]
    if sum(x.startswith("[") and x.lower() != "[global]" for x in lines) != 1:
        return None
    def values(key):
        return [x.split("=", 1)[1].strip() for x in lines
                if "=" in x and x.split("=", 1)[0].strip().lower() == key]
    if values("include") or values("pm.status_path") != [f"/phpfpm_{version}_status"]:
        return None
    address = values("listen")
    if address == [f"/tmp/php-cgi-{version}.sock"]:
        return address[0]
    if address == [f"127.0.0.1:90{version}"]:
        return ("127.0.0.1", 9000 + int(version))
    return None


def status_request(version):
    path = f"/phpfpm_{version}_status"
    params = {"REQUEST_METHOD": "GET", "QUERY_STRING": "json&full",
              "REQUEST_URI": path + "?json&full", "SCRIPT_NAME": path,
              "SCRIPT_FILENAME": path, "SERVER_PROTOCOL": "HTTP/1.1"}
    stream = b"".join(bytes((len(k), len(v))) + k.encode() + v.encode()
                      for k, v in params.items())
    def frame(kind, body=b""):
        return struct.pack("!BBHHBB", 1, kind, 1, len(body), 0, 0) + body
    return frame(1, b"\x00\x01" + bytes(6)) + frame(4, stream) + frame(4) + frame(5)


class SocketIdentityError(ValueError):
    """An unverified listener must not receive the status request."""


def source_reason(error):
    # Only stable codes leave the adapter. Never return exception text or paths.
    for kind, code in ((SocketIdentityError, "socket_identity"), (FileNotFoundError, "missing"),
                       (PermissionError, "denied"), (TimeoutError, "timeout"),
                       (ConnectionRefusedError, "refused"), (OSError, "io")):
        if isinstance(error, kind):
            return code
    return "unverified"


def status_read(version, address, deadline):
    family = socket.AF_INET if isinstance(address, tuple) else socket.AF_UNIX
    if family == socket.AF_UNIX:
        meta = os.lstat(address)
        if not stat.S_ISSOCK(meta.st_mode) or meta.st_uid != 0:
            raise SocketIdentityError()
    def timeout():
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError()
        return left
    with socket.socket(family, socket.SOCK_STREAM) as client:
        def receive(n):
            result = bytearray()
            while len(result) < n:
                client.settimeout(timeout())
                data = client.recv(n - len(result))
                if not data:
                    raise ValueError()
                result.extend(data)
            return result

        client.settimeout(timeout())
        client.connect(address)
        if family == socket.AF_UNIX:
            # Verify the listener before disclosing even the fixed status request.
            _, uid, _ = struct.unpack("3i", client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
            current = os.lstat(address)
            if uid != 0 or current.st_uid != 0 or not os.path.samestat(meta, current):
                raise SocketIdentityError()
        client.settimeout(timeout())
        client.sendall(status_request(version))
        output = bytearray()
        for _ in range(128):
            ver, kind, ident, length, pad, _ = struct.unpack("!BBHHBB", receive(8))
            if ver != 1 or ident != 1 or length + len(output) > STATUS_LIMIT:
                raise ValueError()
            data = receive(length)
            receive(pad)
            if kind == 3 and length == 8 and not any(data[:5]):
                headers, sep, body = output.partition(b"\r\n\r\n")
                if not sep or b"application/json" not in headers.lower():
                    raise ValueError()
                return json.loads(body)
            if kind != 6:
                raise ValueError()
            output.extend(data)
    raise ValueError()


OBSERVE_WP = False
OBSERVE_DATABASE = False
DATABASE_LOG = Path("/www/server/data/mysql-slow.log")

# Fixed display vocabulary only. Never echo a path component or frame text.
WP_COMPONENTS = {
    "plugins": {"wordpress-seo": "Yoast SEO", "woocommerce": "WooCommerce",
                "fusion-builder": "Fusion Builder", "fusion-core": "Fusion Core",
                "wp-mail-smtp": "WP Mail SMTP", "polylang": "Polylang",
                "redis-cache": "Redis Object Cache", "seo-by-rank-math": "Rank Math",
                "contact-form-7": "Contact Form 7", "wp-super-cache": "WP Super Cache"},
    "themes": {"avada": "Avada", "astra": "Astra", "avada-child-theme": "Avada Child"},
}
WP_ENTRY = {"xmlrpc.php": "XML-RPC", "wp-login.php": "Login", "wp-cron.php": "Cron",
            "wp-admin/admin-ajax.php": "Admin AJAX"}


def wp_labels(script, frames, site, root, resolve):
    labels = set()
    prefix = root.rstrip("/") + "/"
    entry = WP_ENTRY.get(script.removeprefix(prefix)) if script.startswith(prefix) else None
    if entry:
        labels.add(entry)
    for line in frames:
        match = re.fullmatch(rb"\[0x[0-9a-fA-F]+\]\s+.{1,256}?\(\)\s+(/.{1,4095}\.php):\d+", line)
        if not match:
            continue
        path = match[1].decode("utf-8", errors="replace")
        if not path.startswith(prefix) or resolve(path) is not site:
            continue
        relative = path[len(prefix):]
        if relative.startswith(("wp-includes/", "wp-admin/")):
            labels.add("WordPress core")
        elif relative.startswith("wp-content/mu-plugins/"):
            labels.add("Must-use plugins")
        elif relative.startswith("wp-content/"):
            parts = relative.split("/", 3)
            if len(parts) != 4 or parts[1] not in WP_COMPONENTS:
                continue
            kind = "Plugin" if parts[1] == "plugins" else "Theme"
            labels.add(kind + " · " + WP_COMPONENTS[parts[1]].get(parts[2].lower(), "Other"))
    return labels


def ranking(counter):
    return [{"label": label, "traces": count}
            for label, count in sorted(counter.items(), key=lambda x: (-x[1], x[0]))[:10]]


DB_METRICS = re.compile(
    rb"# Query_time:\s+(\d{1,7}(?:\.\d{1,6})?)\s+Lock_time:\s+(\d{1,7}(?:\.\d{1,6})?)"
    rb"\s+Rows_sent:\s+(\d{1,11})\s+Rows_examined:\s+(\d{1,11})(?:\s+.*)?")
DB_TIME = re.compile(rb"SET timestamp=(\d{9,10})(?:\.\d{1,6})?;")


def microseconds(value):
    whole, _, fraction = value.partition(b".")
    return int(whole) * 1000000 + int(fraction.ljust(6, b"0"))


def database_evidence(now, minutes, history=None):
    """Read only the configured fixed sample. Never connect to a database."""
    try:
        raw, clipped, _ = snapshot(DATABASE_LOG, TAIL, tail=True)
    except (OSError, ValueError) as exc:
        return {"state": "unavailable", "reason": source_reason(exc)}
    lines = raw.split(b"\n")
    first = int(clipped)
    clipped |= bool(lines[-1]) or len(lines) > 8193
    pending = None
    armed = False
    count = rejected = total = locks = peak = examined = sent = 0
    for raw_line in lines[first:-1][:8192]:
        line = raw_line.rstrip(b"\r")
        if line.startswith((b"# Time:", b"# User@Host:")):
            rejected += int(pending is not None)
            pending = None
            armed = line.startswith(b"# User@Host:")
            continue
        if line.startswith(b"# Query_time:"):
            match = DB_METRICS.fullmatch(line) if armed and len(line) <= 1024 else None
            rejected += int(pending is not None) + int(not match)
            pending = match.groups() if match else None
            armed = False
            continue
        if line.startswith((b"# ", b"use ")) or not line:
            continue
        armed = False
        if pending is None:
            continue
        stamp = DB_TIME.fullmatch(line)
        values, pending = pending, None
        if not stamp:
            rejected += 1
            continue
        epoch = int(stamp[1])
        if not (now // 60 - 59) * 60 <= epoch <= now:
            continue
        duration = microseconds(values[0])
        count += 1
        total += duration
        locks += microseconds(values[1])
        peak = max(peak, duration)
        sent += int(values[2])
        examined += int(values[3])
        if history is not None:
            row = history.setdefault(epoch // 60, dict(utc=epoch // 60 * 60, records=0,
                                     total_us=0, max_us=0, lock_us=0, examined=0, sent=0))
            row["records"] += 1
            row["total_us"] += duration
            row["max_us"] = max(row["max_us"], duration)
            row["lock_us"] += microseconds(values[1])
            row["sent"] += int(values[2])
            row["examined"] += int(values[3])
        point = minutes.setdefault(epoch // 60, [0, 0])
        point[0] += 1
        point[1] = max(point[1], duration)
    rejected += int(pending is not None)
    return dict(state="partial" if clipped or rejected else "observed" if count else "no observations",
                records=count, total_us=total, max_us=peak, lock_us=locks,
                rows_examined=examined, rows_sent=sent, rejected=rejected)


def sql_summary(now, queries, timeline, pools):
    history = {}
    result = database_evidence(now, queries, history)
    if result["state"] == "unavailable":
        return result
    php = Counter()
    if any(p["slowlog"] in ("tail", "partial") for p in pools or []):
        for points in timeline.values():
            for minute, item in points.items():
                php[minute] += item[3]
        for minute, row in history.items():
            row["php"] = php[minute]
    result["minutes"] = [history[k] for k in sorted(history, reverse=True)]
    return result


def attach_context(events, components, queries):
    for event in events:
        labels = Counter()
        for point in event["minutes"]:
            minute = point["utc"] // 60
            labels.update(components.get((event["site"], minute), {}))
            if minute in queries:
                count, peak = queries[minute]
                point["database"] = {"records": count, "max_us": peak}
        if labels:
            event["wordpress"] = ranking(labels)


def slow_paths(base, *, frames=False):
    raw, clipped, _ = snapshot(base / "var/log/slow.log", TAIL, tail=True)
    lines = raw.split(b"\n")
    paths = []
    header = False
    current = None
    for line in lines[int(clipped):-1]:
        if header:
            if line.startswith(b"script_filename = "):
                current = []
                paths.append((line[18:].decode("utf-8", errors="replace"),
                              trace_epoch(header[1:21]), current))
            else:
                clipped = True
        if frames and current is not None and line.startswith(b"[0x"):
            if len(current) < 64 and len(line) <= 4608:
                current.append(line)
            else:
                clipped = True
        if not line.strip():
            current = None
        header = line if re.fullmatch(
            rb"\[\d\d-[A-Za-z]{3}-\d{4} \d\d:\d\d:\d\d\] \[pool [^]]{1,128}\] pid \d+", line) else None
        if header:
            current = None
    return paths, bool(clipped or header or lines[-1] or (raw and not paths))


def owner_index(rows, sites):
    index = {}
    for row, site in zip(rows, sites):
        folder = row[2]
        if not isinstance(folder, str) or not folder.startswith("/") or len(folder) > 4096:
            continue
        folder = os.path.normpath("/" + folder.lstrip("/"))
        if folder in index or site["root"] != "distinct" or site["binding"] != "distinct":
            index[folder] = None
        else:
            index[folder] = site

    def resolve(script):
        if (not isinstance(script, str) or len(script) > 4096 or not script.startswith("/")
                or "\x00" in script or "\ufffd" in script or os.path.normpath(script) != script):
            return None
        parts = script.split("/")
        if len(parts) > 128 or "/" in index or script.startswith("//"):
            return None
        hits = [index[p] for p in ("/".join(parts[:i]) for i in range(2, len(parts))) if p in index]
        if len(hits) != 1 or not hits[0] or hits[0]["stack"] not in ("nginx", "apache"):
            return None
        return hits[0]
    return resolve


def number(value):
    if type(value) is not int or not 0 <= value < 2**63:
        raise ValueError()
    return value


def workers(data):
    if not isinstance(data, dict) or not isinstance(data.get("processes"), list):
        raise ValueError()
    stats = {key: number(data.get(key)) for key in
             ("active processes", "idle processes", "listen queue", "slow requests", "max children reached")}
    processes = data["processes"]
    if len(processes) > 512:
        raise ValueError()
    observations = []
    for worker in processes:
        if not isinstance(worker, dict):
            raise ValueError()
        if worker.get("state") != "Idle" or worker.get("script") in (None, "", "-"):
            continue
        key = tuple(number(worker.get(k)) for k in ("start time", "pid", "requests"))
        if min(key) > 0:
            observations.append((key, worker["script"], number(worker.get("request duration"))))
    return stats, observations


def pressure_sample(stats):
    """Classify a single pool snapshot, never a site or a historical minute."""
    if stats is None:
        return "unknown"
    if stats["listen queue"] > 0:
        return "queued" if stats["idle processes"] else "saturated"
    if not stats["idle processes"] and stats["active processes"]:
        return "busy"
    return "available" if stats["idle processes"] else "unknown"


def child_limit(config):
    # Caller already verified one explicit pool without includes.
    section = False
    values = []
    for line in config.splitlines():
        line = line.partition(";")[0].strip().lower()
        if line.startswith("["):
            section = line != "[global]" and line.endswith("]")
        if re.match(r"^pm\.max_children\s*=", line):
            if not section:
                return None
            values.append(line.partition("=")[2].strip())
    if len(values) == 1 and re.fullmatch(r"[1-9][0-9]{0,6}", values[0]):
        return int(values[0])


def php_evidence(rows, sites, timeline=None, now=None, components=None):
    inspect = components is not None
    roots = {id(site): os.path.normpath(row[2]) for row, site in zip(rows, sites)
             if isinstance(row[2], str)}
    totals = {id(site): Counter() for site in sites} if inspect else {}
    resolve = owner_index(rows, sites)
    pools = []
    for row, site in zip(rows, sites):
        mode = "unverified"
        if site["stack"] == "openlitespeed":
            try:
                raw, _, _ = snapshot(PANEL / "vhost/openlitespeed/detail" / (row[1] + ".conf"), CONFIG_LIMIT)
                if re.search(rb"(?im)^\s*add\s+lsapi:[^\s]+\s+php\b", raw):
                    mode = "LSAPI"
            except (OSError, ValueError):
                pass
        site["php"] = {"mode": mode}
        if inspect:
            site["wordpress"] = {"matched": 0, "labels": []}
    if not any(s["stack"] in ("nginx", "apache") for s in sites):
        return pools
    deadline = time.monotonic() + 2
    for version in PHP_VERSIONS:
        base = PHP_HOME / version
        try:
            raw, _, _ = snapshot(base / "etc/php-fpm.conf", CONFIG_LIMIT)
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as exc:
            pools.append(dict(version=version[0] + "." + version[1], snapshots=0,
                              status="unavailable", slowlog="unavailable",
                              config_reason=source_reason(exc), unmatched=0))
            continue
        config = raw.decode("utf-8", errors="replace")
        address = endpoint(version, config)
        pool = dict(version=version[0] + "." + version[1], snapshots=0,
                    status="unavailable", slowlog="unavailable", unmatched=0)
        pools.append(pool)
        if address:
            pool["child_limit"] = child_limit(config)
        pool["transport"] = "tcp" if isinstance(address, tuple) else "unix" if address else "unsupported"
        try:
            configured = re.findall(r"(?im)^[ \t]*slowlog[ \t]*=[ \t]*([^;\r\n]+)", config)
            if [x.strip() for x in configured] != [str(base / "var/log/slow.log")]:
                raise ValueError()
            paths, clipped = slow_paths(base, frames=inspect)
            pool.update(slowlog="partial" if clipped else "tail", traces=len(paths))
            pool["untimed"] = sum(epoch is None for _, epoch, _ in paths)
            for script, epoch, frames in paths:
                site = resolve(script)
                if site is None:
                    pool["unmatched"] += 1
                else:
                    php = site["php"]
                    php.update(mode="FPM evidence", traces=php.get("traces", 0) + 1)
                    relative = script.removeprefix(roots[id(site)].rstrip("/") + "/")
                    label = WP_ENTRY.get(relative, "Index" if relative == "index.php" else "Other")
                    scripts = php.setdefault("scripts", {})
                    scripts[label] = scripts.get(label, 0) + 1
                    if inspect:
                        labels = wp_labels(script, frames, site, roots[id(site)], resolve)
                        if labels:
                            totals[id(site)].update(labels)
                            site["wordpress"]["matched"] += 1
                    if (timeline is not None and epoch is not None
                            and (now // 60 - 59) * 60 <= epoch <= now):
                        if inspect and labels:
                            components.setdefault((site["site"], epoch // 60), Counter()).update(labels)
                        points = timeline.setdefault(site["site"], {})
                        points.setdefault(epoch // 60, [0, 0, 0, 0])[3] += 1
        except (OSError, ValueError) as exc:
            pool["slow_reason"] = source_reason(exc)
        if not address:
            pool["status_reason"] = "configuration"
            continue
        seen = set()
        pool.update(repeated=0, unmapped_workers=0)
        for _ in range(2):
            if time.monotonic() >= deadline:
                pool["status_reason"] = "budget"
                pool["status"] = "partial" if pool["snapshots"] else "budget"
                break
            try:
                stats, items = workers(status_read(version, address, min(deadline, time.monotonic() + 0.45)))
            except (OSError, ValueError, RecursionError) as exc:
                pool["status_reason"] = source_reason(exc)
                pool["status"] = "partial" if pool["snapshots"] else "unavailable"
                break
            pool.setdefault("pressure", []).append({
                "utc": int(time.time()), "state": pressure_sample(stats),
                "active": stats["active processes"], "idle": stats["idle processes"],
                "queue": stats["listen queue"], "hits": stats["max children reached"]})
            pool.update(status="observed", snapshots=pool["snapshots"] + 1, latest=stats)
            for key, script, duration in items:
                if script == f"/phpfpm_{version}_status":
                    continue
                if key in seen:
                    pool["repeated"] += 1
                    continue
                seen.add(key)
                site = resolve(script)
                if site is None:
                    pool["unmapped_workers"] += 1
                    continue
                samples = pool.setdefault("samples", [])
                if len(samples) < 64:
                    samples.append({"site": site.get("site"), "us": duration})
                php = site["php"]
                php.update(mode="FPM evidence", samples=php.get("samples", 0) + 1,
                           max_us=max(duration, php.get("max_us", 0)))
    if inspect:
        for site in sites:
            counts = totals[id(site)]
            site["wordpress"]["labels"] = ranking(counts)
            site["wordpress"]["components"] = {k: counts[k] for k in sorted(counts)
                                                  if k.startswith(("Plugin · ", "Theme · "))}
    return pools



def trace_epoch(stamp):
    """FPM writes local wall time. Reject impossible or ambiguous local timestamps."""
    try:
        day, month, year = stamp[:11].decode("ascii").split("-")
        hour, minute, second = map(int, stamp[12:].split(b":"))
        local = datetime(int(year), MONTHS.index(month) + 1, int(day), hour, minute, second)
        candidates = {int(local.replace(fold=fold).timestamp()) for fold in (0, 1)}
        if len(candidates) == 1:
            epoch = candidates.pop()
            if datetime.fromtimestamp(epoch) == local:
                return epoch
    except (OSError, ValueError, OverflowError):
        pass
    return None


# Each adapter invocation loads a fresh module. Never persist preferences.
PRESETS = {"standard": (3, 5, 3), "sensitive": (1, 2, 1), "quiet": (10, 15, 10)}
THRESHOLDS = PRESETS["standard"]


def incident_report(sites, timeline, now):
    """Combine only adjacent flagged minutes on a single site. Never sum sites."""
    last = now // 60
    events = []
    concurrent = {}
    observed = baseline_count = 0
    for site in sites:
        name = site["site"]
        buckets = timeline.get(name, {})
        flags = []
        http = site["traffic"]["state"]
        for minute in sorted(buckets):
            if not last - 59 <= minute <= last:
                continue
            requests, errors, closed, slow = buckets[minute]
            observed += 1
            triggers = []
            if errors >= THRESHOLDS[0]:
                triggers.append("5xx")
            if closed >= THRESHOLDS[1]:
                triggers.append("499")
            if slow >= THRESHOLDS[2]:
                triggers.append("slow")
            baseline = None
            before = [buckets.get(m, (0,))[0] for m in range(minute - 5, minute)]
            if requests and minute >= last - 54 and http == "observed" and min(before) > 0:
                baseline_count += 1
                baseline = sorted(before)[2]
                if requests >= max(30, 3 * baseline):
                    triggers.append("burst")
            if not triggers:
                continue
            if not flags or flags[-1]["utc"] != (minute - 1) * 60:
                flags = []
                events.append(dict(site=name, http=http, minutes=flags))
            flags.append(dict(utc=minute * 60, signals=triggers, requests=requests or None,
                              errors=errors if requests else None, closed=closed if requests else None,
                              slow=slow or None, baseline=baseline))
            concurrent.setdefault(minute, set()).add(name)

    events.sort(key=lambda event: (-event["minutes"][-1]["utc"], event["site"]))
    for event in events[:50]:
        overlaps = set()
        for point in event["minutes"]:
            peers = concurrent[point["utc"] // 60] - {event["site"]}
            overlaps.update(peers)
            point["other_count"] = len(peers)
        event["other_sites"] = sorted(overlaps)[:8]
        event["other_count"] = len(overlaps)
    return dict(total=len(events), events=events[:50], observed_site_minutes=observed,
                comparable_minutes=baseline_count, start=(last - 59) * 60, through=now,
                http_sites=sum(bool(site["traffic"].get("requests")) for site in sites),
                partial_sites=sum(site["traffic"]["state"] == "partial" for site in sites))


def inventory(now=None, pools=None, timeline=None, components=None, entries=None):
    rows, bindings = registry() if entries is None else entries
    domains = {}
    owners = {}
    for key, name, path, status in rows:
        if type(key) is not int or key <= 0 or key in domains:
            raise ValueError()
        domains[key] = set()
    for key, domain in bindings:
        if (key not in domains or not isinstance(domain, str) or not domain.strip(". ")
                or len(domain) > 253):
            raise ValueError()
        domain = domain.strip().rstrip(".").lower()
        domains[key].add(domain)
        owners.setdefault(domain, set()).add(key)

    def root(path):
        if (isinstance(path, str) and path.startswith("/") and len(path) <= 4096
                and "\x00" not in path and ".." not in path.split("/")):
            return os.path.normpath("/" + path.lstrip("/"))
        return None

    roots = Counter(root(row[2]) for row in rows)
    names = Counter(row[1] for row in rows)
    sites = []
    for key, name, path, status in rows:
        folder = root(path)
        sites.append({
            "site": "Site " + str(key),
            "stack": stack_for(name) if names[name] == 1 else "ambiguous",
            "state": {"1": "enabled", "0": "disabled"}.get(status, "unknown"),
            "domains": len(domains[key]),
            "binding": ("unknown" if not domains[key] else
                        "shared" if any(len(owners[d]) > 1 for d in domains[key]) else "distinct"),
            "root": "unknown" if not folder else "shared" if roots[folder] > 1 else "distinct",
        })
    if now is not None:
        traffic(rows, sites, now, timeline)
    if pools is not None:
        pools.extend(php_evidence(rows, sites, timeline, now, components))
    return sites


def cpu_ticks():
    try:
        with open("/proc/stat", "rb") as stream:
            fields = stream.readline(512).split()
        if fields[0] == b"cpu" and len(fields) >= 6:
            ticks = list(map(int, fields[1:9]))
            return sum(ticks), sum(ticks[3:5])
    except (OSError, ValueError, IndexError):
        pass
    return None


def host_sample(first):
    """Fixed aggregate counters only. No process names, command lines or IDs."""
    sample = {}
    last = cpu_ticks()
    if first and last and last[0] - first[0] >= 10:
        busy = 1 - (last[1] - first[1]) / (last[0] - first[0])
        if 0 <= busy <= 1:
            sample["cpu"] = round(100 * busy, 1)
    try:
        with open("/proc/meminfo", "rb") as stream:
            match = re.search(rb"(?m)^MemAvailable:\s+([0-9]+) kB", stream.read(4096))
        if match:
            sample["available_mib"] = int(match[1]) // 1024
    except OSError:
        pass
    try:
        sample["load"] = round(os.getloadavg()[0], 2)
        sample["cores"] = os.cpu_count()
    except OSError:
        pass
    return sample


def chart_data(sites, timeline, last):
    # Sparse observations. An absent minute is not evidence of zero activity.
    return {s["site"]: [[m * 60, *values] for m, values in sorted(timeline.get(s["site"], {}).items())
                        if last - 59 <= m <= last] for s in sites}


# Aggregate only complete UTC minutes. These are query horizons, not retention claims.
HORIZONS = {"1h": 60, "6h": 360, "24h": 1440, "7d": 10080, "30d": 43200}
HISTORY_BYTES = 2 * 1024 * 1024
HISTORY_LINES = 16384
ROUTES = {b"/xmlrpc.php": "XML-RPC", b"/wp-login.php": "WordPress login",
          b"/wp-cron.php": "WordPress cron", b"/wp-admin/admin-ajax.php": "WordPress AJAX",
          b"/robots.txt": "Robots file", b"/": "Home"}
AGENT_HINT = re.compile(rb"bot\b|crawler|spider|curl/|wget/|python-requests/|headlesschrome/", re.I)


def endpoint_group(request):
    parts = request.split(b" ", 2)
    if len(parts) != 3 or not parts[2].startswith(b"HTTP/"):
        return "Other"
    path = parts[1].partition(b"?")[0]
    if path == b"/wp-json" or path.startswith(b"/wp-json/"):
        return "WordPress REST"
    if path.startswith(b"/wp-admin/"):
        return ROUTES.get(path, "WordPress admin")
    if path.endswith((b".css", b".js", b".jpg", b".png", b".svg", b".woff2", b".webp")):
        return "Static assets"
    return ROUTES.get(path, "Other")


class Period:
    def __init__(self, start, span):
        self.start, self.span = start, span
        self.points = {}
        self.groups = Counter()
        self.hints = self.size = 0

    def add(self, minute, code, size, group, hint):
        row = self.points.setdefault(minute, [0, 0, 0])
        row[0] += 1
        row[1] += int(code >= 500)
        row[2] += int(code == 499)
        self.groups[group] += 1
        self.hints += int(hint)
        self.size += size

    def summary(self):
        trend = [None] * 60
        errors = closed = 0
        episodes = []
        last_flag = {}
        totals = Counter()
        for minute, (count, failures, disconnects) in sorted(self.points.items()):
            slot = (minute - self.start) * 60 // self.span
            if trend[slot] is None:
                trend[slot] = [0, 0, 0, 0]
            bucket = trend[slot]
            bucket[0] += count
            bucket[1] += failures
            bucket[2] += disconnects
            bucket[3] += 1
            errors += failures
            closed += disconnects
            for kind, value, threshold in (("5xx", failures, THRESHOLDS[0]), ("499", disconnects, THRESHOLDS[1])):
                if value < threshold:
                    continue
                prev = last_flag.get(kind)
                if prev is None or prev["end"] != (minute - 1) * 60:
                    prev = dict(signal=kind, start=minute*60, count=0)
                    episodes.append(prev)
                    last_flag[kind] = prev
                    totals[kind] += 1
                prev["end"] = minute * 60
                prev["count"] += value
        peak = min(self.points, key=lambda t: (-self.points[t][0], t), default=None)
        return dict(start=self.start*60, end=(self.start+self.span)*60,
                    minutes=len(self.points), requests=sum(self.groups.values()),
                    errors=errors, closed=closed, body_bytes=self.size, hints=self.hints,
                    groups=dict(self.groups), trend=trend, episodes=dict(totals),
                    latest=sorted(episodes, key=lambda e: -e["end"])[:12],
                    first=min(self.points)*60 if self.points else None,
                    last=max(self.points)*60 if self.points else None,
                    peak=[peak*60, self.points[peak][0]] if peak is not None else None)


def history_read(filename, stack, now, span):
    stop = now // 60
    current, previous = Period(stop-span, span), Period(stop-2*span, span)
    files, skipped, clipped = [], 0, False
    epoch_of = lru_cache(maxsize=256)(log_epoch)
    for suffix in ("", ".1"):
        path = LOGS / (filename + suffix)
        try:
            raw, truncated, meta = snapshot(path, HISTORY_BYTES, tail=True)
        except FileNotFoundError:
            if suffix:
                break
            raise
        files.append((path, meta))
        # Skip the fragment at a byte boundary and any unfinished trailing line.
        lines = raw.rsplit(b"\n", HISTORY_LINES+2)
        clipped |= truncated or bool(lines[-1]) or len(lines)-1-int(truncated) > HISTORY_LINES
        for line in lines[int(truncated):-1][-HISTORY_LINES:]:
            try:
                epoch, code, size, group, hint = record(line, stack == "openlitespeed", True, epoch_of)
            except (ValueError, OverflowError):
                skipped += 1
                continue
            minute = epoch // 60
            if previous.start <= minute < stop:
                target = current if minute >= current.start else previous
                target.add(minute, code, size, group, hint)
    for path, meta in files:
        observed = path.lstat()
        if not os.path.samestat(meta, observed) or observed.st_size < meta.st_size:
            raise ValueError()
    return dict(state="partial" if skipped or clipped else "sampled",
                files=len(files), skipped=skipped, clipped=clipped, span=span,
                current=current.summary(), previous=previous.summary())


def get_history(site, window):
    if (not isinstance(site, str) or not re.fullmatch(r"Site [1-9][0-9]{0,18}", site)
            or not isinstance(window, str) or window not in HORIZONS):
        return {"ok": False, "code": "invalid_history"}
    try:
        now = int(time.time())
        rows, bindings = registry()
        sites = inventory(entries=(rows, bindings))
        sources, owners = log_sources(rows, sites)
        result = {"state": "unavailable"}
        for item, (filename, state, _, proxy) in zip(sites, sources):
            if item["site"] != site:
                continue
            if not filename:
                result = {"state": state}
            elif owners[filename] != 1 or owners[filename+".1"]:
                result = {"state": "shared"}
            else:
                result = history_read(filename, item["stack"], now, HORIZONS[window])
                result["proxy"] = proxy
            break
        return {"ok": True, "backend_version": VERSION,
                "history": dict(result, site=site, window=window, as_of=now)}
    except OverflowError:
        return {"ok": False, "code": "limit"}
    except (sqlite3.Error, OSError, TypeError, ValueError):
        return {"ok": False, "code": "history_unavailable"}


def get_info():
    try:
        first = cpu_ticks()
        now = int(time.time())
        pools = [] if OBSERVE_PHP else None
        timeline = {}
        components, queries = {}, {}
        sites = inventory(now, pools, timeline, components if OBSERVE_WP and OBSERVE_PHP else None)
        report = incident_report(sites, timeline, now)
        database = sql_summary(now, queries, timeline, pools) if OBSERVE_DATABASE else None
        attach_context(report["events"], components, queries)
        return {"ok": True, "backend_version": VERSION,
                "data": {"name": NAME, "as_of": now, "sites": sites, "pools": pools,
                         "incidents": report, "database": database,
                         "host": host_sample(first), "series": chart_data(sites, timeline, now // 60)}}
    except OverflowError:
        return {"ok": False, "code": "limit"}
    except (sqlite3.Error, OSError, ValueError, TypeError):
        return {"ok": False, "code": "inventory_unavailable"}
