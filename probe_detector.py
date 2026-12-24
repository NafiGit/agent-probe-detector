#!/usr/bin/env python3
"""Spot agent-style probing in your own access logs. Reads a file; never sends requests."""
import argparse
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import parse_qsl, unquote, urlsplit

CLF = re.compile(
    r'^(?P<ip>\S+) \S+ .*?\[(?P<time>[^\]]+)\] "(?P<req>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) \S+'
    r'(?: "(?:[^"\\]|\\.)*" "(?P<ua>(?:[^"\\]|\\.)*)")?'
)
SECRET = re.compile(
    r"/\.env(\.|/|$)|/\.(git|aws|ssh|svn|hg)(/|$)|/\.htpasswd|/wp-config\.php|/id_rsa|\.(sql|bak|pem)$", re.I)
SOURCEMAP = re.compile(r"\.map$", re.I)
ADMIN = re.compile(
    r"/(admin|wp-admin|debug|_debug|__debug__|actuator|phpinfo|server-status|_profiler|console|phpmyadmin)(/|\.php|$)",
    re.I)
PREVIEW = re.compile(r"(^|[.-])(staging|stage|preview|dev|pr-?\d+)([.-]|$)", re.I)
STATIC = re.compile(r"\.(js|css|png|jpe?g|gif|svg|webp|ico|woff2?|map|mp4|ts|m4s)$", re.I)
# Query keys that count up during normal use.
BENIGN_PARAMS = {"page", "p", "offset", "limit", "start", "v", "ver", "t", "ts", "_", "w", "h",
                 "width", "height", "size", "q", "year", "month"}

BURST_404 = (8, 60)      # count, seconds
STORM_429 = (5, 120)
UA_SWITCH_SECONDS = 300
ENUM_MIN = 5             # distinct numbers in a near-consecutive run
SUSPICIOUS, LIKELY = 25, 60


def parse_time(value):
    """Return epoch seconds, or None."""
    if value is None or isinstance(value, bool):
        return None
    try:
        if isinstance(value, (int, float)):
            return value / 1000 if value > 1e11 else float(value)
        value = str(value)
        if "/" in value:
            return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z").timestamp()
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
    except (ValueError, OverflowError, OSError):
        return None


def parse_line(line):
    """Parse one JSON-lines or common/combined record. Returns a dict or None."""
    line = line.strip()
    if line.startswith("{"):
        try:
            d = json.loads(line)
        except (ValueError, RecursionError):
            return None

        def pick(*keys):
            return next((d[k] for k in keys if d.get(k) not in (None, "")), None)

        ip = pick("ip", "client_ip", "remote_addr")
        url = pick("path", "url", "request_uri")
        status = pick("status", "status_code")
        ua, host = pick("user_agent", "ua"), pick("host", "hostname")
        when = pick("time", "timestamp", "ts")
    else:
        m = CLF.match(line)
        if not m:
            return None
        parts = m["req"].split()
        ip, status, ua, when, host = m["ip"], m["status"], m["ua"], m["time"], None
        url = parts[1] if len(parts) > 1 else None
    if ip is None or url is None:
        return None
    try:
        status = int(status)
        url = str(url)
        if url.lower().startswith(("http://", "https://")):
            s = urlsplit(url)
            host = host or s.hostname
            path, query = s.path or "/", s.query
        else:
            path, _, query = url.partition("?")
    except (TypeError, ValueError, OverflowError):
        return None
    return {"ip": str(ip), "path": unquote(path), "query": query, "status": status,
            "ua": str(ua or ""), "host": str(host or "").lower().split(":")[0], "time": parse_time(when)}


def max_in_window(times, seconds):
    best = left = 0
    for right, t in enumerate(times):
        while t - times[left] > seconds:
            left += 1
        best = max(best, right - left + 1)
    return best


def longest_run(numbers):
    """Longest run of distinct integers whose neighbours differ by at most 2."""
    best = run = 0
    prev = None
    for n in sorted(numbers):
        run = run + 1 if prev is not None and n - prev <= 2 else 1
        best, prev = max(best, run), n
    return best


def enum_keys(e):
    """Yield (template, number) pairs, e.g. ('/invoice?id={n}', 3) or ('/pr-{n}', 2)."""
    path = e["path"]
    if not STATIC.search(path):
        segs = path.split("/")
        for i, seg in enumerate(segs):
            m = re.fullmatch(r"([A-Za-z_]+[-_]|)([0-9]{1,15})", seg)
            if m:
                yield "/".join(segs[:i] + [m[1] + "{n}"] + segs[i + 1:]), int(m[2])
        for key, val in parse_qsl(e["query"]):
            m = re.fullmatch(r"([A-Za-z_]+[-_]|)([0-9]{1,15})", val)
            if m and key.lower() not in BENIGN_PARAMS:
                yield f"{path}?{key}={m[1]}{{n}}", int(m[2])
    m = re.match(r"(pr|preview|deploy)-?([0-9]{1,15})\.(.+)", e["host"])
    if m:
        yield f"host {m[1]}-{{n}}.{m[3]}", int(m[2])


def analyze_ip(ip, events):
    secrets, maps, admin_hit, admin_miss, exposed = set(), set(), set(), set(), set()
    t404, t429, previews, numbers = [], [], 0, defaultdict(set)
    blocked, switches = {}, []
    for e in events:
        path, status, t = e["path"], e["status"], e["t"]
        if SECRET.search(path):
            secrets.add(path)
            if 200 <= status < 300:
                exposed.add(path)
        elif SOURCEMAP.search(path):
            maps.add(path)
        elif ADMIN.search(path):
            (admin_hit if status < 400 else admin_miss).add(path)
        if status == 404:
            t404.append(t)
        if status == 429:
            t429.append(t)
        if PREVIEW.search(e["host"]):
            previews += 1
        for template, n in enum_keys(e):
            numbers[template].add(n)
        key = (e["host"], path)
        if key in blocked:
            when, ua = blocked[key]
            if e["ua"] != ua and t - when <= UA_SWITCH_SECONDS:
                switches.append(path)
                del blocked[key]
        if status == 403:
            blocked[key] = (t, e["ua"])
    admin_miss -= admin_hit
    enums = {k: len(v) for k, v in numbers.items() if longest_run(v) >= ENUM_MIN}
    burst = max_in_window(t404, BURST_404[1])
    storm = max_in_window(t429, STORM_429[1])

    points = {
        "sensitive_paths": min(45, 15 * len(secrets)),
        "source_maps": min(10, 5 * len(maps)),
        "debug_admin": min(30, 10 * len(admin_miss) + 3 * len(admin_hit)),
        "404_burst": 20 if burst >= BURST_404[0] else 0,
        "id_enumeration": 25 if enums else 0,
        "ua_switch_after_403": 25 if switches else 0,
        "429_persistence": 20 if storm >= STORM_429[0] else 0,
    }
    # Preview hosts are context only: visiting your own staging site is not an attack.
    points["preview_hosts"] = 5 if previews and any(points.values()) else 0
    score = min(100, sum(points.values()))
    behaviours = sum([
        bool(points["sensitive_paths"] or points["source_maps"] or points["debug_admin"]),
        bool(points["404_burst"]), bool(enums), bool(switches), bool(points["429_persistence"])])
    verdict = ("likely-agent-probe" if score >= LIKELY and behaviours >= 2
               else "suspicious" if score >= SUSPICIOUS else "clean")
    return {
        "ip": ip, "score": score, "verdict": verdict, "requests": len(events),
        "evidence": {
            "sensitive_paths": len(secrets), "source_maps": len(maps),
            "debug_admin": len(admin_miss | admin_hit), "status_404": len(t404),
            "max_404_per_60s": burst, "id_enumeration_patterns": len(enums),
            "ua_switch_after_403": len(switches), "status_429": len(t429),
            "max_429_per_120s": storm, "preview_host_hits": previews,
        },
        "points": {k: v for k, v in points.items() if v},
        "examples": {
            "sensitive_paths": sorted(secrets | maps | admin_miss | admin_hit)[:5],
            "enumeration": [f"{k} ({v} values)" for k, v in sorted(enums.items())[:3]],
            "ua_switch": switches[:3],
        },
        "served_2xx": sorted(exposed),
    }


def analyze(lines):
    events, skipped = [], 0
    for line in lines:
        line = line.strip().lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        e = parse_line(line)
        if e:
            events.append(e)
        else:
            skipped += 1
    # Without a timestamp on every record, treat line order as one request per second.
    timed = all(e["time"] is not None for e in events)
    for i, e in enumerate(events):
        e["t"] = e["time"] if timed else i
    events.sort(key=lambda e: e["t"])
    by_ip = defaultdict(list)
    for e in events:
        by_ip[e["ip"]].append(e)
    results = sorted((analyze_ip(ip, ev) for ip, ev in by_ip.items()), key=lambda r: (-r["score"], r["ip"]))
    return {"parsed": len(events), "skipped": skipped, "timestamps_used": timed, "results": results}


def safe(text):
    """Log content is attacker-controlled: never send control characters to the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def render(report, shown):
    out = [f"agent-probe-detector: {report['parsed']} requests parsed, {report['skipped']} lines skipped, "
           f"{len(report['results'])} source IPs"]
    if not report["timestamps_used"]:
        out.append("note: some records lack timestamps; line order used as one request per second")
    for r in shown:
        out.append(f"\n{safe(r['ip'])}  score {r['score']}/100  {r['verdict'].upper()}  ({r['requests']} requests)")
        found = ", ".join(f"{k}={v}" for k, v in r["evidence"].items() if v)
        out.append(f"  evidence: {found or 'none'}")
        for name, items in r["examples"].items():
            if items:
                out.append(f"  {name}: {safe(', '.join(items))}")
        if r["served_2xx"]:
            out.append(f"  CHECK NOW, sensitive path returned 2xx: {safe(', '.join(r['served_2xx']))}")
    if len(shown) < len(report["results"]):
        out.append(f"\n{len(report['results']) - len(shown)} IPs below --min-score not shown")
    return "\n".join(out)


class Parser(argparse.ArgumentParser):
    def error(self, message):  # argparse exits 2 by default, which here means "probe found"
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def main(argv=None):
    p = Parser(description="Detect agent-style probing in access logs (read-only, offline).")
    p.add_argument("logfile")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--min-score", type=int, default=0, metavar="N",
                   help="only list IPs scoring at least N (does not change the exit code)")
    args = p.parse_args(argv)
    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as f:
            report = analyze(f)
    except OSError as err:
        print(f"error: cannot read {safe(args.logfile)}: {err.strerror}", file=sys.stderr)
        return 1
    if report["skipped"] and not report["parsed"]:
        print("error: no line matched a supported log format", file=sys.stderr)
        return 1
    shown = [r for r in report["results"] if r["score"] >= args.min_score]
    if args.json:
        print(json.dumps({**report, "results": shown}, indent=2))
    else:
        print(render(report, shown))
    return 2 if any(r["verdict"] == "likely-agent-probe" for r in report["results"]) else 0


if __name__ == "__main__":
    sys.exit(main())
