# agent-probe-detector

AI agents used as attack tools don't behave like one noisy scanner. Cloudflare has reported agents probing
staging and preview URLs, hunting sensitive files, walking sequential IDs, switching user agents after a block
and carrying on through 429s. Each request can look ordinary; the pattern per source is what gives it away.

This tool reads **your own** access logs and scores each source IP for that pattern. Python 3 standard
library only, offline, read-only.

## What it detects

| Signal | Rule | Points |
| --- | --- | --- |
| Secret files (`.env`, `.git`, `.aws`, `.sql`, `.bak`, ...) | distinct paths | 15 each, max 45 |
| Source maps (`.map`) | distinct paths | 5 each, max 10 |
| Debug and admin paths | distinct paths | 10 each if refused, 3 if served, max 30 |
| 404 burst | 8 or more in 60 s | 20 |
| Sequential IDs (`invoice=1,2,3`, `pr-1`, `pr-2`, preview hostnames) | run of 5 or more | 25 |
| New user agent after a 403 on the same host and path | within 300 s | 25 |
| 429 persistence | 5 or more in 120 s | 20 |
| Preview or staging hostname | only alongside another signal | 5 |

Scores are capped at 100. Verdicts:

- `likely-agent-probe`: score 60 or more **and** at least two different behaviours
- `suspicious`: score 25 or more
- `clean`: everything else

A verdict describes behaviour. It cannot prove an AI agent is behind it; a conventional scanner can match too.
If a secret file request returned 2xx, the report says `CHECK NOW`: look at what was actually served.

## Run

```sh
python3 probe_detector.py sample_attack.log            # human report, exits 2
python3 probe_detector.py sample_clean.log             # exits 0
python3 probe_detector.py access.log --json            # machine output
python3 probe_detector.py access.log --min-score 25    # hide low scorers
python3 -m unittest -v
```

Input: common or combined access log lines, or JSON lines with `ip`/`client_ip`/`remote_addr`,
`path`/`url`/`request_uri`, `status`, `user_agent`/`ua`, and optionally `host`/`hostname` and
`time`/`timestamp`/`ts`. Blank lines and `#` comments are ignored.

`--min-score N` filters which IPs are listed. It does not change verdicts or the exit code.

For a browser demo, open `index.html` from disk. It runs a JavaScript port of the detectors on pasted lines.
The bundled samples are **synthetic** (TEST-NET IPs, example.com).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | no likely probe (there may still be `suspicious` IPs) |
| 1 | file unreadable, no line in a supported format, or usage error |
| 2 | at least one likely probe |

## Screenshots

![Demo page analysing the synthetic attack sample: 203.0.113.66 scores 100 out of 100, verdict likely agent probe, with evidence counts](docs/screenshot-attack.png)

![Demo page analysing the synthetic clean sample: three source IPs, all with a clean verdict](docs/screenshot-clean.png)

## Limits

- Grouping is by IP. An agent that rotates IPs is split up and may stay under every threshold; users behind
  one NAT are merged.
- Behind a CDN or proxy, log the real client IP first, or every request appears to come from the proxy.
- Slow probing stays under the 404 and 429 windows.
- Common and combined logs have no host field, so preview-host detection needs JSON lines or absolute URLs.
- Without a timestamp on every record, line order is treated as one request per second, so time windows are rough.
- False positives are possible: your own QA crawler, uptime checks, or date-like paths such as `/archive/2026/1`.
  Non-numeric IDs (UUIDs, hashes) are not examined.
- The whole log is held in memory, and gzipped files must be decompressed first.
- Thresholds are heuristics tested on synthetic data only, not calibrated on real attack traffic.

## Defensive use

The tool never sends a request. It is meant for logs you own or are authorised to review. Logs contain personal
data, so keep reports private. Treat a finding as a lead to investigate, not as grounds for automatic blocking.
If you find exposed secrets, rotate them, and keep preview deployments behind authentication.
