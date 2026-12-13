# linux-scores.py - daily health score of the Linux servers

`linux-scores.py` gives every Linux server (Proxmox host, LXC, VM) a **score from 100 % to 0 %, for each day**, computed from the
logs collected by `collect-all-advise.sh`: Linux, fail2ban, nginx, Odoo (application logs) and PostgreSQL. It also runs
`lynis audit system` on each host of `HOSTS` and keeps the hardening index and the suggestions.

**Run it after the collection**: `collect-all-advise.sh` first, then `linux-scores.py`.

```bash
linux-scores.py                                   # the archives of /var/lib/collect-all-advise (default), Lynis included
linux-scores.py --input DIR --days 14             # a folder of extracted logs, the last 14 days
linux-scores.py --no-lynis --lang en              # no Lynis audit, English messages
linux-scores.py -c FILE --config-merge            # rewrite FILE from the new default, keeping its values
```

Results, in `/var/lib/linux-scores/` (default):

- `linux-scores.html`: one self-contained file (summary, a section per host, days with penalties, links to RDAP for the attacking
  addresses, banned addresses, Lynis suggestions).
- `scores.tsv`: one line per host and day (columns `odoo_stops`, `odoo_down_s` and `not_counted` added in 0.4; `form_views`, `form_posts`, `secret_files`, `facets` and `rate_limited` in 0.5).
- `lynis/HOST.dat`: the Lynis report of each host.

## Score

Each day starts at 100 points; each cause is capped:

| Cause | Penalty |
|---|---|
| nginx 5xx answers (from 20 requests) | 250 points per 100 % of 5xx, up to 25 |
| Attack requests (SQL injection families) | 3 per request, up to 30 |
| fail2ban bans | 3 per ban, up to 15 |
| Failed SSH logins | 1 per 20, up to 15 |
| System errors (out of memory, I/O errors, segfaults, failed units) | 5 per error, up to 20 |
| nginx 444 probes | 1 per 100, up to 10 |
| Odoo 5xx answers | 4 per answer, up to 20 |
| Odoo slow requests (SQL time + Python time >= 5 s, as `--slow` of app-log-live) | 1 per request, up to 10 |
| Odoo ERROR / CRITICAL lines and tracebacks | 1 per 5, up to 15 |
| PostgreSQL ERROR lines | 1 per 10, up to 10 |

### Counters of the other attacks (0.5)

Per day and per address, with no effect on the score: account forms **displayed** (GET: a page read) and **sent** (POST: an e-mail or
an account each), secret files asked for (`.env`, `.git/`, keys, `id_rsa`...), filter combinations (`/event?tags=[..]`,
`/blog/tag/a,b`) and requests refused with 429. The detail of the day gives the 5 most active addresses of each counter and points out
a distributed network (many addresses, few requests each).

### Stops of Odoo

The stops of Odoo are read in the app-log-live logs: systemd "Stopping" then "Started" lines of the Odoo service, and connections
refused by Odoo as seen by NGINX (grouped as in app-log-live: less than 5 minutes apart). Two stops less than 120 s apart are one
stop: an update often restarts Odoo several times. The report shows, per day and for the period, the **number of stops and their
length in seconds** (example: update of November 27, from 03:11:26 to 03:28:21, 1015 s, 2 starts of the service).

The NGINX 5xx, Odoo 5xx, slow requests, Odoo errors and PostgreSQL errors written during a stop, or in the `OUTAGE_MARGIN` seconds
after it (120 by default), **are not counted** in the score: they are the effect of the stop. They stay visible apart (column
"Non comptées (arrêt)" and the detail of the day). A stop removes no point by itself.

A day with no log of a host shows **n/d**. A day with logs and no event shows 100. The last day of the collection can be partial.

## Lynis

Lynis runs on each host of `HOSTS` by default. It is **installed when it is missing**; `--no-install` refuses the installation
(the host is then reported as `[FAIL]`); `--no-lynis` skips the audit and reads the reports already stored. The hardening index is
shown beside the daily scores; it does not change them.

## Configuration

`/etc/default/linux-scores.conf`, then `~/.linux-scores.conf`, then the command line. The file is created at the first run with
every option commented (its default value). See `linux-scores.conf.example`.

| Key | Option | Default |
|---|---|---|
| `DAYS` | `--days N` | all the days |
| `HOSTS` | | none (Lynis skipped) |
| `HTML` | `--html FILE` | `/var/lib/linux-scores/linux-scores.html` |
| `INPUT` | `--input PATH` | `/var/lib/collect-all-advise` |
| `LANGUAGE` | `--lang fr\|en` | fr |
| `OUTAGE_MARGIN` | `--outage-margin SECONDS` | 120 (errors not counted during a stop of Odoo and these seconds after it) |
| `OUTPUT` | `--output DIR` | `/var/lib/linux-scores` |
| `YEAR` | `--year YYYY` | current year (syslog lines have no year) |

`--config-merge` rewrites the configuration file from the new default and keeps its values; the old file is copied to
`FILE.bak-YYYYMMDD-HHMMSS` first. `--changelog` shows the changes of this program.

## Limits

- nginx rotates its logs about every 18 days; the other logs keep more, depending on the collection.
- A clean score does not prove that an application is not injectable: only the PostgreSQL side (`sqli-investigate.py`,
  `odoo-sql-maint.sh`) can show it.
- The penalties are a heuristic: they are written in the code and in the method of the report.
