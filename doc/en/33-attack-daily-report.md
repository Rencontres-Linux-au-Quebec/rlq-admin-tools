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

Each day of the period has one row. By default, the period is in **calendar days, local time**: the last N days, today included (`--days 2` gives yesterday and today). With `--report-relative`, the period is **rolling**: it starts N days before the minute of the run. nginx requests are then counted to the minute; the first row is only part of its day (see "Values to check").

Columns are named `application.measure` for measures tied to an application, and `measure` for the others. The `_ip` suffix gives the number of **distinct** addresses instead of the number of events (before version 0.8: `_ips`). The `TOTAL` row adds up the days, except for the `_ip` columns: there it gives the number of distinct addresses over the whole period.

The first columns follow the **path of a request**, from left to right: received before the firewall, blocked by the firewall, received by nginx, blocked by nginx (SQL injection or other attack), served by the application.

| Column | Meaning | Source |
|---|---|---|
| `received` | requests received before the firewall: `fw_blocked` + `<app>.requests` of all applications | computed |
| `fw_blocked` | packets blocked by the firewall (CrowdSec list); `-` before the first day of this record | `CROWDSEC_STATE_DIR`, `blocked-daily.tsv` |
| `<app>.requests` | HTTP requests received by nginx | access logs (`ACCESS_LOG`) |
| `<app>.requests_ip` | distinct addresses that sent these requests | access logs |
| `<app>.nginx_sqli` | SQL injections blocked by nginx alone (answer 400 or more, without the application) | access logs |
| `<app>.nginx_blocked` | other requests blocked by nginx alone (probes, rate limits, connections closed with `444`...) | access logs |
| `<app>.app` | requests served by the application (Odoo, BigBlueButton, YunoHost) | access logs |
| `<app>.sqli` | requests whose **decoded** URL contains an SQL injection family | access logs |
| `<app>.sqli_ip` | distinct addresses of the `<app>.sqli` requests | access logs |
| `<app>.sqli_app` | SQL injections served by the application: always to examine | access logs |
| `<app>.probes` | requests for sensitive files (`/.env`, `/.git`, `wp-login`, `phpmyadmin`...) | access logs |
| `<app>.probes_ip` | distinct addresses of the probes | access logs |
| `fail2ban` | fail2ban bans, all jails | `FAIL2BAN_LOG` |
| `fail2ban_ip` | distinct addresses banned by fail2ban | `FAIL2BAN_LOG` |
| `audit_bans` | bans recorded by `nginx-log-audit.sh` (manual and automatic) | `bans.tsv` in `NGINX_LOG_AUDIT_STATE_DIR` |
| `audit_bans_ip` | distinct addresses of these bans | `bans.tsv` |
| `audit_lifts` | ban lifts recorded by `nginx-log-audit.sh` | `bans.tsv` |
| `gate_refusals` | automatic bans refused by the gate of `nginx-log-audit.sh` | `gate-refusals.tsv` |
| `alerts` | `web-monitor.py` alerts, by kind (attack, Odoo, nginx, health...) | `alert-history.tsv` in `WEB_MONITOR_STATE_DIR` |
| `ssh_failed` | failed SSH logins | `AUTH_LOG`, or the systemd journal when the files are missing |
| `ssh_failed_ip` | distinct addresses of the failed SSH logins | idem |
| `pg_errors` | PostgreSQL errors (lines of level `ERROR`, counted once per message type) | `POSTGRES_LOG` |
| `pg_auth` | PostgreSQL authentication failures | `POSTGRES_LOG` |
| `pg_syntax` | PostgreSQL SQL syntax errors | `POSTGRES_LOG` |

**Blocked by nginx or served by the application**: the program reads the `us=` field (`$upstream_status`) of the log format installed by `nginx-hardening.sh`. `us=-` with a status of 400 or more means nginx answered alone (499, the client gone, is excluded). In a log without `us=`, only `444` and `429`, which nginx alone gives, count as blocked.

**Packets and requests**: the firewall counts packets, not requests (one refused connection can send several packets). `received` is therefore an order of magnitude. `fw_blocked` only counts the CrowdSec list: fail2ban bans are in the `fail2ban` column.

### Values to check (*)

A star `*` after a value marks an **approximate** figure, to check before any decision. The program sets it when it knows:

- `<app>.sqli`, `<app>.sqli_ip`, `<app>.sqli_app`, `<app>.nginx_sqli`: the day contains at least one request matched only by the `boolean` family, the broadest pattern, which may hit a legitimate parameter. Check the URLs with `sqli-investigate.py`.
- `alerts`: always marked. The alerts include the repeats of the `app-health-check.py` check that wrongly reports "status: 303" (a normal redirect) until it follows the redirect.
- First row of a rolling period (`--report-relative`): it starts in mid-day. The columns read from files (`fw_blocked`, `received`, `fail2ban`, `audit_*`, `gate_refusals`, `alerts`, `ssh_failed`, `pg_*`) are then counted for the whole day; only nginx requests are exact to the minute.
- Unreadable log: when a log could not be read, the columns of its application are marked for all days (an `[ATTN]` warning says so too).

The `TOTAL` row carries a star as soon as one day of the column is marked. In text, the star follows the value and a legend under the table recalls it. In CSV, the star is part of the cell. In JSON, the keys `uncertain` (per day) and `uncertain_totals` list the marked columns. In HTML, the star is a superscript.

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
| bans | reverse DNS name of the banned addresses (30 at most, 8 seconds): a banned CDN address is critical; a banned allowlisted address (0.27) is given with the number and date of its bans, the lift that followed, and its current state read in the firewall (iptables, ufw), in fail2ban and in the CrowdSec lists: critical while it is still banned or when that state cannot be read (without root), warning once it is no longer banned, info (0.28) once it is no longer banned and every fail2ban jail now ignores it (`ignoreip`); bans in a loop; gate refusals (`gate-refusals.tsv`) |
| high rate | addresses with at least 3000 requests in one day, marked allowlist, search robot or home connection (probably a member or yourself): nginx rate limit (`limit_req`) rather than a ban |
| SSH | no readable source; password logins allowed; no ban by the `sshd` jail: expected while no address reaches `maxretry` in one day (read from fail2ban, 5 by default); the journald reminder and `fail2ban-client status sshd` come (0.29) only when an address reached `maxretry` without being banned |
| fail2ban | missing on an exposed server (critical) |
| development server | host name with `dev`, `test`, `staging` or `preprod` and more than 50 visitors: keep it to the local network or the VPN |

In CSV, the recommendations go to the standard error so that the output stays data; in JSON, they are in the `advice` key; in HTML, in an expandable section.

## Report in Odoo (--html-odoo)

`--html-odoo` (or `HTML_ODOO=yes`) also writes the HTML page of the report in `/var/lib/attack-daily-report/` (key `HTML_DIR`), named `YYYY-MM-DD_HHMMSS_server.html`. The module `rlq_attack_report` of the repository rlq-odoo-addons reads this folder and shows the reports in **Settings > RLQ > Attack report**: the date and time of generation, the server, the period and the number of abnormal values, with a list to pick the report (the latest by default). The page is shown in an isolated frame.

There is no login and no API key: the folder belongs to root with the group of the account that runs Odoo (mode 750, files 640). Odoo reads the reports, it cannot change them. The group is found from the systemd unit of Odoo (`ODOO_HTML_GROUP` to force it). The last 60 pages of each server are kept (`ODOO_HTML_KEEP`). The program must run as root, in the container of Odoo. A failure (not root, group not found, cannot write) is explained and gives the exit code 1; the report is shown anyway.

### Password

```bash
sudo attack-daily-report.py --html-odoo-password     # in the container of Odoo
```

The command asks to choose the password (at least 12 characters, with lower case, upper case, digit and special character), then encrypts the pages already written in clear. From then on, each daily or hourly page is encrypted (AES-256-GCM, key derived by PBKDF2-SHA256) and decrypted by the browser. The password is asked for the first page opened, then kept in memory until the tab is reloaded or closed. Odoo must be opened over HTTPS.

* `ODOO_HTML_PROTECT=auto` (default): pages in clear, with a warning, as long as there is no password; encrypted afterwards. `yes`: never in clear. `no`: always in clear.
* The password is kept in `/etc/attack-daily-report/html-odoo.password` (`ODOO_HTML_PASSWORD_FILE`), readable by root only. It is in the same container as Odoo: the account of Odoo cannot read it, but root and the backups of the container can.
* After a change, the pages already encrypted open with the former password.
* Still readable: the server, the date, the period and the version of the program.
* The encryption uses `pve-security-audit.py` (same repository) and the package `python3-cryptography`, offered for installation when missing.

## Configuration

Files read in this order (the last one wins; the command line always has priority):

1. `/etc/default/app-default.conf` (common to all programs)
2. `/etc/default/attack-daily-report.conf` (system file)
3. `~/.app-default.conf` (common, personal)
4. `~/.attack-daily-report.conf` (if it exists)

The program prints the line "Configuration read: ..." at startup. The full model, with every key, is `doc/en/attack-daily-report.conf.example`. Main keys: `ACCESS_LOG`, `ADVISE_RUN`, `ADVISE_RUN_TIMEOUT`, `AUTH_LOG`, `CROWDSEC_STATE_DIR`, `DAYS`, `FAIL2BAN_LOG`, `FORMAT`, `HTML_DIR`, `HTML_ODOO`, `NGINX_LOG_AUDIT_STATE_DIR`, `ODOO_HTML_GROUP`, `ODOO_HTML_KEEP`, `ODOO_HTML_PASSWORD_FILE`, `ODOO_HTML_PROTECT`, `POSTGRES_LOG`, `WEB_MONITOR_STATE_DIR`, `OUTPUT`.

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
| `--hourly` | one row per hour over the last 24 hours, nginx logs only (see "Hourly report") |
| `--disable-hourly` | stops and removes the automatic hourly report (systemd timer), root needed |
| `--enable-daily` | installs the systemd timer that writes the HTML page of the day for Odoo every day at 23:59, root needed |
| `--disable-daily` | stops and removes the daily report timer, root needed |
| `--enable-hourly` | installs the systemd timer of the hourly report, once an hour, root needed |
| `--html-odoo` | also writes the HTML page for Odoo in `HTML_DIR`: Settings > RLQ > Attack report (`HTML_ODOO=yes`) |
| `--html-odoo-password` | sets or changes the password asked to open the pages in Odoo, encrypts the pages still in clear, then exits (root, terminal; `ODOO_HTML_PASSWORD_FILE`) |
| `--lang LANG` | message language: `en` or `fr` |
| `--menu` | menu of the common operations (if `dialog` is installed) |
| `--no-advise-run` | with `--advise`: show the commands without running them (`ADVISE_RUN=no`) |
| `--output FILE` | writes the report to this file (mode 600) |
| `--report-err` | error report to copy and paste at the end of the run |
| `--report-relative` | rolling period: the last N days counted back from this minute, instead of calendar days |
| `--theme N` | color theme, from 0 to 4 |
| `-v, --verbose` | shows each step on the standard error |
| `--version` | shows the name and version |

## Hourly report (--hourly)

`--hourly` produces **one row per hour** over the last 24 hours (the last hour included), from the nginx logs. It is meant to validate values quickly: an hour of attacks shows in a few log files.

- Only the nginx columns are present: `<app>.requests`, `<app>.nginx_sqli`, `<app>.nginx_blocked`, `<app>.app`, `<app>.sqli`, `<app>.sqli_app`, `<app>.probes` and their `_ip` columns. The other sources (fail2ban, bans, SSH, PostgreSQL, firewall, alerts) are read per day only and do not appear in this report.
- `--days`, `--report-relative` and `--advise` do not apply; `--hourly` and `--advise` together give an error.
- The stars `*` still apply: SQL injections matched only by the `boolean` family are marked.

### Automatic hourly report (optional)

The report is produced automatically only if you enable it. Two commands, run as root, manage the systemd timer:

```bash
sudo attack-daily-report.py --enable-daily      # installs the timer: one HTML page a day at 23:59
sudo attack-daily-report.py --enable-hourly     # installs the timer: one report per hour
sudo attack-daily-report.py --disable-hourly    # stops the timer and removes its unit files
```

`--enable-daily` writes `/etc/systemd/system/attack-daily-report-daily.service` and `.timer` (`OnCalendar=*-*-* 23:59:00`, local time of the machine, `Persistent=true`: a catch-up run at boot if the machine was off). Every evening the service runs `attack-daily-report.py --format html --html-odoo`: the page of the day (from 00:00 to the run) is written in `HTML_DIR`, so Odoo has the full statistics of the day. `--disable-daily` stops the timer and removes both unit files.

`--enable-hourly` writes `/etc/systemd/system/attack-daily-report-hourly.service` and `.timer`, with the absolute path of the program that runs it, creates the folder `/var/lib/attack-daily-report/hourly` (mode 750), then enables the timer. Every hour, a file `rapport-AAAAMMJJ_HH.html` is added to this folder. `--disable-hourly` stops the timer and removes both unit files; the reports already written are kept. The program does not delete old reports: a rotation is still to be set up.

## Known limits

- The report only sees what the logs keep: coverage depends on the rotation and retention of each log.
- nginx times are converted to local time. Syslog lines have no year: the current year is used, or the previous one when the date would be in the future.
- No ban does not prove there was no attack: a 2xx answer to an SQL injection does not prove the absence of injection. Only the PostgreSQL logs can confirm the queries that were executed.
- The recommendations rest on this server only. For every server, run the program on each one.
- The reverse DNS lookup of the banned addresses uses the resolver of the server: an address without a name is not classified.
- On standard output, the `csv` or `json` format starts with the version line when the configuration (not the command line) selects that format: use `--output` in that case.
