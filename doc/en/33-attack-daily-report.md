# attack-daily-report.py - daily report of the attacks (read-only)

Produces, day by day over the last 30 days (or `--days N`), a report of the attacks on the server: SQL injections, sensitive file probes, banned addresses, failed SSH logins, PostgreSQL errors and alerts. The applications and services present are detected automatically (nginx, PostgreSQL, SSH, fail2ban, Odoo, BigBlueButton, YunoHost).

> **Rights**: reading the nginx logs needs the `adm` group; reading `auth.log` and the fail2ban logs needs root. The program changes nothing: no ban, no lift, no restart.

## Contents

- [Getting started](#getting-started)
- [What is counted](#what-is-counted)
- [Output formats](#output-formats)
- [Recommendations (--advise)](#recommendations---advise)
- [Report in Odoo (--html-odoo)](#report-in-odoo---html-odoo)
- [Configuration](#configuration)
- [Options](#options)
- [Known limits](#known-limits)

## Getting started

```bash
attack-daily-report.py                              # text, 30 days, applications detected
attack-daily-report.py --details                    # text, with the addresses of each day
sudo attack-daily-report.py --advise --days 60      # text, with recommendations from the problems found
attack-daily-report.py --days 7 --format json       # JSON, 7 days
sudo attack-daily-report.py --format html --output /var/lib/attack-daily-report/report.html
```

The HTML report opens in a browser: check boxes show or hide the columns, and each day expands to show its addresses.

## What is counted

Each day of the period has one row. Columns are named `application.measure` for measures tied to an application, and `measure` for the others.

The first columns follow the **path of a request**, left to right: received before the firewall, blocked by the firewall, received by nginx, blocked by nginx (SQL injection or other attack), passed to the application.

| Column | Meaning |
|---|---|
| `received` | received before the firewall: packets blocked by the firewall + requests received by nginx |
| `fw_blocked` | packets blocked by the firewall (CrowdSec list), read in `blocked-daily.tsv` of `sync-crowdsec-blocklist.sh` 1.45 or later; `-` before the first day of that record |
| `<app>.requests` | HTTP requests received by nginx |
| `<app>.nginx_sqli` | SQL injections blocked by nginx itself (answer 400 or more, without the application) |
| `<app>.nginx_blocked` | other requests blocked by nginx (probes, rate limit, connections closed with `444`...) |
| `<app>.app` | requests passed to the application (Odoo, BigBlueButton, YunoHost) |
| `<app>.sqli` | requests whose **decoded** URL contains an SQL injection |
| `<app>.sqli_app` | SQL injections passed to the application: always to examine |
| `<app>.probes` | requests to sensitive files (`/.env`, `/.git`, `wp-login`, etc.) |
| `fail2ban` | fail2ban bans (all jails) |
| `audit_bans` | bans recorded by `nginx-log-audit.sh` (manual and automatic) |
| `audit_lifts` | ban lifts recorded by `nginx-log-audit.sh` |
| `gate_refusals` | automatic bans refused by the gate of `nginx-log-audit.sh` |
| `alerts` | `web-monitor.py` alerts, by kind (attack, Odoo, nginx, etc.) |
| `ssh_failed` | failed SSH logins |
| `pg_errors`, `pg_auth`, `pg_syntax` | PostgreSQL errors, authentication failures, SQL syntax errors |

Columns ending in `_ip` give the number of **distinct** addresses of the day, instead of the number of events (before version 0.8: `_ips`).

**Blocked by nginx or passed to the application**: the program reads the field `us=` (`$upstream_status`) of the log format installed by `nginx-hardening.sh`. `us=-` with a status of 400 or more means that nginx answered alone (499, the client gone, is left out). In a log without `us=`, only `444` and `429`, which only nginx gives, count as blocked.

**Packets and requests**: the firewall counts packets, not requests (a refused connection can send several packets). `received` is therefore an order of magnitude. `fw_blocked` counts the CrowdSec list only: the fail2ban bans are in the column `fail2ban`.

**Abnormal values**: in color in a terminal and in the HTML page, in the key `flags` of each day in JSON, and listed under the legend when the output is redirected.

- **red**: `sqli_app`, `pg_syntax` or `pg_auth` above 0;
- **yellow**: a day of at least 3 times the median of its column, and of 10 or more.

Recognised SQL injection families: `union`, `error`, `order-by`, `boolean`, `time`, `schema` (the same families as `sqli-investigate.py`).

## Output formats

| Format | Use |
|---|---|
| `text` (default) | table for the terminal; `--details` adds the main addresses of each day |
| `csv` | one row per day, last row `total`; for a spreadsheet |
| `json` | full structure (applications, columns, values, details per day); for automatic processing |
| `html` | self-contained page: columns and details shown or hidden on screen |

With `--output FILE`, the report is written to the file in mode 600, because it contains IP addresses.

## Recommendations (--advise)

`--advise` adds a section of recommendations to the report, the most serious first: `[CRITICAL]`, `[WARNING]`, `[INFO]`. Each recommendation gives the facts found and the commands to run. The program checks what it can itself, and changes nothing on the server.

**Commands run** (0.8): the **read-only** commands of the recommendations are run, and their output is shown under each one (40 lines at most), so that the report holds what is needed to decide. Only the commands of an allowlist are run: `grep`, `zgrep`, `awk`, `sort`, `uniq`, `head`, `tail`, `cut`, `wc`, `ss`, `journalctl`, `sqli-investigate.py`, `web-monitor.py --alert-history`, `nginx-log-audit.sh --ban-history` and `--investigate` (with `--no-prompt`), `fail2ban-client status` and `get`. A redirection, a `;`, a `&&` or a substitution is enough for a command not to be run. The commands that change something (install, reload a service, lift a ban, write a file) stay suggestions. Each command gets `ADVISE_RUN_TIMEOUT` seconds (60 by default), and all of them 600 seconds. `--no-advise-run` or `ADVISE_RUN=no`: nothing is run. `sqli-investigate.py` writes its results to its own folder (`/var/lib/sqli-investigate`). The commands read the logs of the configuration (`ACCESS_LOG`, `POSTGRES_LOG`).

| Situation | What the program checks or advises |
|---|---|
| SQL injections | waves (consecutive days); 2xx answers to injections (critical); number blocked by nginx and passed to the application; `sqli-investigate.py --top 20` and the PostgreSQL STATEMENT line |
| PostgreSQL errors | recurring errors and their most frequent messages; syntax errors on injection days (critical); authentication failures |
| alerts | `web-monitor.py --alert-history --days N`, N covering the first alert |
| bans | reverse DNS name of the banned addresses (30 at most, 8 seconds): a banned CDN or allowlisted address is critical; bans in a loop; gate refusals (`gate-refusals.tsv`) |
| high rate | addresses with at least 3000 requests in one day, marked allowlist, search robot or home connection (probably a member or yourself): nginx rate limit (`limit_req`) rather than a ban |
| SSH | no readable source; password logins allowed; no ban by the `sshd` jail (which must read journald when sshd writes only there) |
| fail2ban | missing on an exposed server (critical) |
| development server | host name with `dev`, `test`, `staging` or `preprod` and more than 50 visitors: keep it to the local network or the VPN |

In CSV, the recommendations go to the standard error so that the output stays data; in JSON, they are in the `advice` key; in HTML, in an expandable section.

## Report in Odoo (--html-odoo)

`--html-odoo` (or `HTML_ODOO=yes`) also sends the HTML page of the report to Odoo, in the menu **Settings > RLQ > Attack report**. This menu shows the date and time of generation, the server, the period and the number of abnormal values, with a list to pick the report to show (the latest by default). It needs the module `rlq_attack_report` of the repository rlq-odoo-addons: it keeps the last 60 reports of each server (system parameter `rlq_attack_report.keep`) and shows the page in an isolated frame.

The report goes through the external API of Odoo (XML-RPC), with the API key of an account of the group "Attack report: publication" (for example the robot `tux-bot`). This group may only add reports. Keys: `ODOO_URL` (default `http://127.0.0.1:8069`), `ODOO_DB` (empty: the only database of the server), `ODOO_LOGIN`, `ODOO_API_KEY`. The key is never given on the command line: the `ODOO_API_KEY` variable, or the configuration file in mode 600 (the program warns when other accounts can read it). A failed sending is explained (module missing, account outside the group, key refused, Odoo unreachable) and gives the exit code 1; the report is shown anyway.

## Configuration

Files read in this order (the last one wins; the command line always has priority):

1. `/etc/default/app-default.conf` (common to all programs)
2. `/etc/default/attack-daily-report.conf` (system file)
3. `~/.attack-daily-report.conf` (if it exists)

The program prints the line "Configuration read: ..." at startup. The full model, with every key, is `doc/en/attack-daily-report.conf.example`. Main keys: `ACCESS_LOG`, `ADVISE_RUN`, `ADVISE_RUN_TIMEOUT`, `AUTH_LOG`, `CROWDSEC_STATE_DIR`, `DAYS`, `FAIL2BAN_LOG`, `FORMAT`, `HTML_ODOO`, `NGINX_LOG_AUDIT_STATE_DIR`, `ODOO_API_KEY`, `ODOO_DB`, `ODOO_LOGIN`, `ODOO_URL`, `POSTGRES_LOG`, `WEB_MONITOR_STATE_DIR`, `OUTPUT`.

When run as root, `nginx-log-audit.sh` wrote its ban journal in the home folder of the user who ran it. Set the right path in `NGINX_LOG_AUDIT_STATE_DIR` if it is not `/root/.local/state/nginx-log-audit`.

## Options

| Option | Effect |
|---|---|
| `--advise` | adds the recommendations from the problems found (see above) |
| `--app NAMES` | applications to report, separated by commas (`odoo`, `bbb`, `yunohost`), instead of detecting them |
| `--changelog` | shows the change log of the program |
| `-c, --config FILE` | reads this file only |
| `--config-merge` | merges the configuration file with the model, then exits |
| `--days N` | number of days, from 1 to 366 (default 30) |
| `--details` | text format: main addresses of each day |
| `--format FORMAT` | `text`, `csv`, `json` or `html` |
| `-h, --help` | shows the help |
| `--html-odoo` | also sends the HTML page to Odoo: Settings > RLQ > Attack report (`HTML_ODOO=yes`) |
| `--lang LANG` | message language: `en` or `fr` |
| `--menu` | menu of the common operations (if `dialog` is installed) |
| `--no-advise-run` | with `--advise`: show the commands without running them (`ADVISE_RUN=no`) |
| `--output FILE` | writes the report to this file (mode 600) |
| `--report-err` | error report to copy and paste at the end of the run |
| `--theme N` | color theme, from 0 to 4 |
| `-v, --verbose` | shows each step on the standard error |
| `--version` | shows the name and version |

## Known limits

- The report only sees what the logs keep: coverage depends on the rotation and retention of each log.
- nginx times are converted to local time. Syslog lines have no year: the current year is used, or the previous one when the date would be in the future.
- No ban does not prove there was no attack: a 2xx answer to an SQL injection does not prove the absence of injection. Only the PostgreSQL logs can confirm the queries that were executed.
- The recommendations rest on this server only. For every server, run the program on each one.
- The reverse DNS lookup of the banned addresses uses the resolver of the server: an address without a name is not classified.
- On standard output, the `csv` or `json` format starts with the version line when the configuration (not the command line) selects that format: use `--output` in that case.
