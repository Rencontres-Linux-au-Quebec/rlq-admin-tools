# web-monitor.py - orchestrator, summaries and one-question fixes

Runs the suite's tools on a schedule, **alerts only when action is needed**, and gives a numbered summary of traffic and security. It is the program to start with on a new server and the one to put on a timer.

```bash
web-monitor.py --install-timer --interval-hours 1   # systemd timer, one pass per hour
web-monitor.py --status                             # timer state, last pass, last alert
web-monitor.py --alert-history --days 30            # alert history: alerts, bans and lifts (manual and automatic), refusals of the gate
web-monitor.py --summary --days 7                   # traffic, blocks and attacks, errors, requests per DNS name, highlights, log coverage
web-monitor.py --hourly --days 14                   # visitors, pages and requests per hour of the day (average and today), calmest hours
web-monitor.py --apply                              # make the recommended fixes, one question per fix
web-monitor.py --apply --yes                        # same, without questions
web-monitor.py --list-users --table --sort last --reverse   # Odoo logins (or BBB participants) with traffic
web-monitor.py --unban-check                        # re-evaluate manual bans
```

## Alert history (2.94)

`web-monitor.py --alert-history` (menu: "Alert history") shows, oldest first, for the last `--days N` days (30 by default):

- the **alerts** of each pass (`/var/lib/web-monitor/alert-history.tsv`, 6 months kept), whether an e-mail was sent or not;
- the **problems seen live by app-log-live.py** (2.95: attacks, stops of Odoo, nginx, PostgreSQL, errors, 5xx, health alerts; `alert-history-app-log-live.tsv`);
- the **bans and lifts**, manual and automatic (ban journal `bans.tsv` of `nginx-log-audit.sh`, also readable with
  `nginx-log-audit.sh --ban-history`); an automatic ban has the reason "fail2ban `<jail>`";
- the **automatic bans refused** by the gate of `nginx-log-audit.sh` (score under 3, protected address): `gate-refusals.tsv`.

Since 2.113, the IP addresses are aligned in their own column: date, type, IP, event. When an alert is about several addresses, each one has its line.

Since 2026-12-01, the automatic bans no longer wait for the e-mail notifications: every decision is kept in this history.

## What a pass does

1. Runs `nginx-log-audit.sh`, `app-health-check.py`, `app-log-check.py` and checks bans, timers and mail.
2. Decides whether something needs attention; if yes, e-mails the alert (relay configured by `nginx-hardening.sh`, step 0d) and records the recommended IPs.
3. At a terminal, offers to ban the recommended addresses (`--no-prompt` to skip) and to open the full report in `less` (`--no-pager`).

`--dry-run` shows the decision without sending e-mail or moving log positions; with `--save-recommended` it still saves the recommended IPs (used by the `b` key of `app-log-live.py`).

## Recommendations are verified

A recommendation states the **real cause**: the program itself evaluates the `location ~` blocks of `nginx -T` for each path that crosses nginx ("rule missing" differs from "server block not including the snippet"). Fixes available through `--apply` include bans, nginx reload, `nginx-hardening.sh --update`, and timer repair. A timer pointing to a configuration file that does not exist is reported.

## Logged-in users are not trusted blindly

The summary has a section **SUSPICIOUS ACTIVITY OF LOGGED-IN USERS**: every account that logged in gets a score made of signs that each have an innocent explanation - only their sum deserves attention.

| Sign | Points |
|---|---|
| malicious URLs requested (sensitive files, injections, PHP...) | 3 |
| burst of pages (15 or more distinct pages within 10 s), scripting tool User-Agent, Odoo access refused for its UID, forms submitted in bulk, address shared by several portal accounts, banned address, disposable e-mail | 2 each |
| failed logins, password resets, 6+ addresses, many 4xx errors, new account (first login in the last 7 days), misspelled e-mail domain | 1 each |

2-3 = *to watch*, 4 and more = *suspicious*. Watched accounts are always listed.

```bash
web-monitor.py --suspect-users                      # the accounts of the section, then: investigate [N] / [a] all
web-monitor.py --investigate-user user@example.org  # one account: Odoo record, ALL its IP addresses, activity, e-mail, Internet
web-monitor.py --watch-odoo-user user@example.org   # always listed, marked [watched] in app-log-live.py
web-monitor.py --ban-odoo-user user@example.org     # investigation, then confirmation
web-monitor.py --unban-odoo-user user@example.org   # account restored, addresses unbanned
```

**Investigation.** The account in Odoo (creation, OAuth provider, logins, registrations, messages, surveys), every IP address it used (each investigated by `nginx-log-audit.sh --investigate`, with the other accounts seen on it), its activity over the whole history kept, its e-mail address (syntax, typo, disposable domain, mail server of the domain) and - only after a yes, or `--internet` - the Internet: StopForumSpam (spam reports of the e-mail and the addresses), Gravatar, a web search of the exact address. These lookups send the address to third parties; `NGINX_TOOLS_INTERNET=off` disables them.

**Ban.** The Odoo account is **archived** (no more login, open sessions end, the e-mail cannot be reused for a new account) and the addresses used by *no other account* are banned at the firewall (`nginx-log-audit.sh --ban`). Internal accounts, the administrator and the public user are never archived - in the program and in the SQL itself. Everything is recorded in `/var/lib/nginx-tools/odoo-users.tsv` (`apps/_odoo_users.py`), which `--unban-odoo-user` uses to undo it and which tells `nginx-log-audit.sh` that the addresses of a banned account are no longer "a legitimate user".

## Notes

* A redirect (3xx, small page) from nginx to a malicious URL is a **rejection** for the monitor.
* `--list-users` on Odoo reads PostgreSQL (root); "Odoo does not record the end of a session", so *connected* means "logged in, not logged out, active within the last minutes".

* `--list-users` on BigBlueButton ends with a comparison of the nginx logs with the Greenlight database (root): for each account, the last sign-in kept by the database, its address in the logs, the last meeting entered with the account and the last one entered by a guest of the same name. `--sort last`: the latest participants first, with the time. Before it, the 20 latest visits to the meetings with their entry, exit and duration, from the logs of BigBlueButton (`bbb-web`); the columns `left` (last exit) and `minutes` (time spent in the meetings) come from there too. Those who stay until the end have no exit line of their own: the end of the meeting is used. BigBlueButton deletes these logs after about 14 days: each run of the timer keeps the visits (name typed, entry, exit) for 180 days in `/var/lib/web-monitor/bbb-visits.tsv`, readable by root only.
* `--list-users --table` also shows, per account, the **pages read**, the **pages written** (forms and records sent - not the reads of the Odoo web client), the **MB received** (what nginx sent) and the **MB sent** (size of its requests; needs `rl=$request_length` at the end of the `combined_host` log format, nginx-odoo-config 1.11 - `?` otherwise). `--sort written|received|sent`.
* `--list-users --table` is a **compact** table: no space around the cells, each column as narrow as its content (titles cut, at least 4 characters, on two lines when they have two words). Fields: `num,uid,ip,ipseen,ipcountry,vpn,name,login,created,first,last,left,logins,minutes,type,events,surveys,phone,country,city,groups,tags,systems,browsers,read,written,received,sent,email` - choose them and their order with `--table-fields` (`all` = every field; by default all but `tags` and `email`). **IP seen**: the account's address with the latest request in the nginx logs, even without a new login (`--sort seen`). **IP country**: country of the owner of each address block according to RDAP / whois (the registry, not a geolocation; yellow when it differs from the Odoo contact's country). **VPN**: the block owner is a known VPN, Tor, a relay (iCloud Private Relay, Cloudflare WARP) or a hosting company (data center) - a guess from the owner's name, not a proof (`--sort vpn`); each address is looked up once on the Internet (rdap.org, otherwise whois), then served by the address cache for 90 days (`NGINX_TOOLS_INTERNET=off`: cache only). **Account created**: creation date of the Odoo account, cyan under 7 days (`--sort created`). Every 5th line is underlined. The title of the sorted column is in cyan. Every setting has a key in the configuration file (`TABLE_FIELDS`, `SORT`, `STATS`, `GROUP`, `CSV`...); actions (`--apply`, `--ban-*`, `--list-users`) stay on the command line. Events = registrations not cancelled, surveys = surveys completed; groups = those created in Odoo or by an `rlq_*` module. In a terminal: last login today in green, account created today in cyan, the busiest accounts in yellow.
* `--group NAME` (members of an Odoo group, accents ignored), `--csv FILE` (every value, never cut; `;` separator, decimal comma in French: Excel opens it directly), `--repeat-header` (titles also at the bottom), `--stats` (members per group and tag, internal / portal, countries, e-mail domains, systems, browsers, top 10 of the most active accounts).

## Options
`--theme N` (2.87) chooses a color theme (0 = terminal colors, 1 dark background, 2 light background, 3 and 4: high contrast); `THEME` in the configuration; see `00-overview.md`.

<!-- AIDE:DEBUT -->
```text
usage: web-monitor.py [--alert-history] [--anonymize] [--app NAME] [--apply]
                      [--ban-odoo-user LOGIN] [--ban-recommended] [--changelog] [-c FILE]
                      [--config-merge] [--csv FILE] [--days N] [--details] [--dry-run]
                      [--group NAME] [-h] [--hourly] [--install-timer] [--internet]
                      [--interval-hours N] [--investigate-user LOGIN] [--lang LANG] [--list-users]
                      [--menu] [--no-pager] [--no-prompt] [--repeat-header] [--report-err]
                      [--reverse] [--run] [--save-recommended] [--sort KEY] [--stats] [--status]
                      [--summary] [--suspect-users] [--table] [--table-fields FIELDS] [--theme N]
                      [--unban-check] [--unban-odoo-user LOGIN] [--uninstall-timer]
                      [--unwatch-odoo-user LOGIN] [-v] [--version] [--watch-odoo-user LOGIN]
                      [--yes]

Automatic nginx + Odoo monitoring: runs the project's tools, alerts only if action is needed.

options:
  --alert-history       Alert history: alerts of the runs, bans and lifts (manual and automatic),
                        automatic bans refused by the gate (--days N, default 30)
  --anonymize           Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                        with stable pseudonyms; key ANONYMIZE
  --app NAME            Application behind nginx (profile apps/NAME.conf: odoo, bbb…) — detected
                        automatically by default
  --apply               Summary, then the program makes the recommended fixes itself (bans, nginx
                        reload, nginx-hardening.sh --update, timer…): one question per fix, --yes
                        without questions
  --ban-odoo-user LOGIN
                        Ban an Odoo account after its investigation: account archived (no more
                        login, sessions ended), IP addresses used by no other account banned at
                        the firewall; with confirmation (--yes: without)
  --ban-recommended     Ban the IPs recommended by the last pass, ONE BY ONE on a terminal, each
                        with its own investigation (no --yes, no bulk)
  --changelog           Show the changelog
  -c, --config FILE     Configuration file to read ALONE (otherwise: /etc/default/web-
                        monitor.conf, then the personal file .web-monitor.conf; UPPERCASE options:
                        APP, DAYS, DETAILS, INTERVAL_HOURS, LANGUAGE, NO_PAGER, NO_PROMPT,
                        REVERSE, SORT, TABLE)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --csv FILE            With --list-users: also write every value, never cut, in a CSV file (« ; »
                        separator, decimal comma in French: Excel opens it directly; - = standard
                        output)
  --days N              With --summary, --hourly or --list-users: limit to the last N days (1 to
                        366; summary: 30 by default)
  --details             With --list-users: add each account's traffic (slower to compute)
  --dry-run             Run the tools and show the decision, without e-mail or changing the log
                        reading positions
  --group NAME          With --list-users: only the members of this Odoo group (exact name,
                        otherwise part of the name; accents and case ignored)
  -h, --help            show this help message and exit
  --hourly              Visitors, page views and requests per hour of the day: average of the past
                        days (--days N, 30 by default) and today; busiest and calmest hours
  --install-timer       Install and enable the systemd timer
  --internet            With --suspect-users, --investigate-user, --ban-odoo-user: search the
                        e-mail and the IP addresses on the Internet (StopForumSpam, Gravatar,
                        DuckDuckGo) without asking — they are sent to these services
  --interval-hours N    With --install-timer: interval in hours, 1 to 24 (default: 1)
  --investigate-user LOGIN
                        Investigation of ONE Odoo account (all its IP addresses, other accounts on
                        them, e-mail, Internet with consent), then the offer to ban or watch it
  --lang LANG           Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --list-users          List all Odoo logins (or BigBlueButton participants) in alphabetical order
  --menu                interactive menu of the common operations (dialog if installed; terminal
                        required)
  --no-pager            Do not offer to open the full report in less at the end of a pass
  --no-prompt           Do not offer to ban the recommended IPs at the end of a pass
  --repeat-header       With --table: the column titles also at the bottom of the table
  --report-err          At the end, show an error report to copy and paste (program, version,
                        server, failures, warnings); without ban questions or pager
  --reverse             With --sort: reverse the sort order
  --run                 Run the monitoring (default behavior)
  --save-recommended    With --dry-run: still saves the recommended IPs (used by the b key of app-
                        log-live.py)
  --sort KEY            With --list-users: sort order — name (default), login, uid, ip, created,
                        first, last,left, logins, minutes, type, os, pages, written, received, sent,
                        events, surveys, seen, vpn; name, login, ip, uid, first, os: ascending;
                        the others: descending
  --stats               With --list-users: statistics at the end — members per group and tag,
                        internal / portal, countries, e-mail domains, systems, browsers, top 10 of
                        the most active accounts (logins, minutes, pages read and written, MB,
                        events, surveys)
  --status              Timer state, last pass, last alert
  --summary             Numbered summary (today, D-1, D-2, 7 days, 30 days or --days N): traffic,
                        blocks and attacks, errors, highlights, log coverage
  --suspect-users       Logged-in Odoo accounts whose activity is suspicious (score: bursts,
                        tools, refused accesses, forms in bulk, malicious URLs, disposable
                        e-mail…) and watched accounts, then investigation of each one (all its IP
                        addresses, e-mail, Internet) with the offer to ban or watch it
  --table               With --list-users: compact numbered table, one column per field (--table-
                        fields), each as narrow as its content (titles cut, on two lines), colors
                        for today's logins and the busiest accounts
  --table-fields FIELDS
                        With --table or --csv: the fields to show, in that order, separated by
                        commas (all: every field) — num,uid,ip,ipseen,name,login,ipcountry,vpn,cre
                        ated,first,last,left,logins,minutes,type,events,surveys,phone,country,city,grou
                        ps,tags,systems,browsers,read,written,received,sent,email (implies --list-
                        users --table)
  --theme N             Color theme (2.87): 0 = the colors of the terminal (default); 1 = dark
                        background; 2 = light background; 3 = dark background, high contrast; 4 =
                        light background, high contrast. Every color is replaced by the nearest
                        one that reads on that background (python3 apps/_theme.py --demo shows
                        them). THEME in the configuration file; also in /etc/default/app-
                        default.conf for all the programs
  --unban-check         Re-evaluate manual bans (runs nginx-log-audit.sh --unban-check)
  --unban-odoo-user LOGIN
                        Lift the ban of an Odoo account: account restored and the IP addresses
                        banned with it unbanned
  --uninstall-timer     Remove the systemd timer
  --unwatch-odoo-user LOGIN
                        Stop watching an Odoo account
  -v, --verbose         Show each command run
  --version             show program's version number and exit
  --watch-odoo-user LOGIN
                        Watch an Odoo account: always listed in the summary (SUSPICIOUS ACTIVITY
                        section) and marked in app-log-live.py
  --yes                 With --apply, --ban-odoo-user, --unban-odoo-user: without questions
                        (--suspect-users: every account investigated, none banned)
```
<!-- AIDE:FIN -->
