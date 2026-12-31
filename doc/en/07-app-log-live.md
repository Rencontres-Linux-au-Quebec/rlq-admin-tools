# app-log-live.py - real-time Odoo log and dashboard

Follows the Odoo journal (`journalctl -f`) and rewrites each line for humans: **who** (the Odoo user behind an address, from PostgreSQL, cached), **where** (country), whether the address is the team, a named place, the server itself (`127.0.0.1` = this program), or **banned** (`[banned: fail2ban|CrowdSec]`). Suspicious requests are shown in reverse video; slow requests (`--slow`, 5 s) and errors can beep (`--chime`).

```bash
app-log-live.py                     # follow, with the recent history
app-log-live.py --level 5 --health 30      # dashboard level 5; health alert every 30 min if something is wrong
app-log-live.py --accentuate-group "Team"  # contacts of an Odoo tag in white bold on blue
app-log-live.py --modules-startup          # table of installed custom modules at start-up
app-log-live.py --summary --no-follow      # print the summary and leave
```

## Keys (press `?` for the menu)

* `Ctrl-G` dashboard (health, resources, address cache, languages, top 10 URLs, Odoo errors); `1`-`9` choose its level; `Ctrl-T` only what changed since the last display (the summary counts the requests per name of the DNS column, without the unidentified addresses); `Ctrl-C` stop and print the session summary (which includes the number of members of each `RLQ*` group).
* Switches changed on the fly: `a` accentuate group, `c` chime, `d`/`t` name column width, `e` exclude IPs, `H` health period, `i` hide IP, `q` hide the Odoo module lines (`--hide-addons`), `l` highlight words, `m` minimal, `M` installed modules table with sorting, `L` latest modules, `n` only not-found, `o` only lines containing a text, `r` copy-paste error report, `s` suspicious only, `T` periodic report, `v` verbose, `w` watch URLs, `C` save the changed settings to the configuration file.
* Switches while running (1.170), current value shown in the `?` menu, saved by `W`: `J` --log-merge (nginx line and Odoo line together, with `x` --log-nginx), `B` --status-header, `C` --truncate (shortened or whole lines), `O` --utc, `Q` --slow (threshold of the slow requests, asked), `Z` --status-every (asked), `K` --no-ban-prompt, `y` --no-sitemap, `u` --hide-user-agent. The options that decide what is read (--since, --grep, --app, --log-dir...) are set at startup only; the menu names them.
* `z` (1.163) analysis of the problems raised, with probable causes and recommended solutions: see the section « Analysis of the problems raised » below.
* `S`/`I` latest survey / event registrations (30 days), `E` error detail, `D` site diagnostic (why the maintenance page appears), `G` members of each `RLQ*` group, `b` ban the recommended addresses (1.155: only those that `nginx-log-audit.sh --investigate` recommends too: each address is first checked by that program, the one that bans; the others are listed with its verdict).
* `--hide-addons` (key `q`): hides the INFO lines of the Odoo modules (`odoo.addons.*`: crons, websocket, fetchmail...), and those of `odoo.models.unlink` (records deleted) and `odoo.modules.registry` (cache invalidations). Never hidden: errors (WARNING, ERROR, CRITICAL, traces), e-mails being sent (`mail_mail`, `ir_mail_server`, "successfully sent") and generated files (`ir_actions_report`, PDF...). Pressing `q` again shows how many lines were hidden.

## Service always running and log of each day (1.216)

```bash
sudo app-log-live.py --install-service     # systemd service app-log-live: started now and at each start of the server, restarted if it stops
sudo app-log-live.py --live                # live follow on screen (as without option)
sudo app-log-live.py --show-day            # log of today with its colors (less -R)
sudo app-log-live.py --show-day 1          # yesterday's; --show-day 2026-12-01: a given day
sudo app-log-live.py --uninstall-service   # stops and removes the service
```

- The **service** runs `app-log-live.py --daemon`: no screen nor keyboard. It writes the whole live stream, **nginx requests
  included**, to the daily log `/var/log/app-log-live/app-log-live-SERVER-YYYY-MM-DD.log`, and the problems to the alert history.
  The display filters of the configuration (ONLY, SUSPECT, ERRORS_ONLY...) do not apply to the service. It writes no HTML copy.
  At the start it reads the sign-ins of the last 7 days (names of the people).
- A session started by hand (`--live` or no option) **while the service runs** only shows. It writes neither the daily log nor the
  alert history, since the service already writes them: no line is written twice.
- **Log of a day**: `--show-day [DATE]`, the `#` key of a live session (the day is asked) or the program menu. It opens with
  `less -R`, which keeps the colors. `less -r` keeps them too, but also shows the other control characters as they are. The command
  is changed with `--day-pager` or `DAY_PAGER`. In a pipe, the file is copied as it is.
- **Follow without the program**: `sudo tail -F /var/log/app-log-live/app-log-live-$(hostname)-current.log`. This fixed link always
  points to the log of the day (1.217): `tail -F` (capital F) moves to the new file by itself at midnight. `tail -f` (small f) would
  stay on the previous day's. The program is still useful for the filters, the actions (ban, errors, history) and the on-screen
  anonymization.
- **Address cache**: the DNS names and the RDAP owners are kept in `/var/lib/nginx-tools/ip-cache.sqlite`, shared by the service, the
  manual sessions started with `sudo`, web-monitor.py and nginx-log-audit.sh. An address is looked up only once (DNS name 30 days,
  "no name" 3 days, RDAP and country 90 days; addresses not seen again for 180 days are erased). Started without `sudo`, the program
  uses another cache, `~/.cache/nginx-tools/ip-cache.sqlite`. Content: `python3 apps/_cache_ip.py --stats`.
- Disk space: with the nginx requests, count about 10 MB per day on PROD, kept `LOG_KEEP_DAYS` days (180 by default).

## Alert history (key `!`, option `--alert-history`, 1.215)

While following live, app-log-live writes the problems it sees into `/var/lib/web-monitor/alert-history-app-log-live.tsv`
(6 months kept), whatever the display filters:

| Kind | What is written |
|---|---|
| ATTACK | SQL injection attempt, sensitive files or known flaws, account form **sent** (POST), 60 filter combinations in one hour, rate limit of nginx exceeded (once per hour and per address) |
| ODOO | stops and starts of the service (systemd lines), Odoo unreachable from nginx (start of each interruption) |
| NGINX | other nginx errors |
| POSTGRES | PostgreSQL errors seen by Odoo (`OperationalError`, too many connections, deadlock, lost connection...) |
| PROBLEM | Odoo errors (ERROR, CRITICAL), 5xx answers, problems of the server itself (firewall, open port, fail2ban, failed service, full disk: once a day, 1.313) |
| HEALTH | each health alert (`--health`) |

The same problem is written at most once per period (10 minutes; one hour for an attacking address). Several app-log-live open at
the same time do not write the same line twice. The lines already in the journal at the start and `--advise` are never written.
Since 1.320 a thread writes this file: a saturated disk (backup of a VM) no longer freezes the display.

The `!` key (number of days asked, 7 by default), the option `--alert-history --days N` and the menu entry "Alert history" show
`web-monitor.py --alert-history`: these problems, the alerts of web-monitor.py, the bans and lifts (manual and automatic) and the
bans refused by the gate, in time order.

## State of the server (1.313)

The health of the dashboard also shows the state of the server itself: firewall active or not, ports open to other machines with no firewall rule (with the name of the program), fail2ban stopped, systemd services in failure, disks used at 90 % or more. A new problem is announced in the stream by a red line `SERVER ALERT`, and kept in the alert history once a day as long as it lasts.

## Updates to run: UPD-SYS, UPD-NGX, UPD-CFG, UPD-SVC (1.316)

Shown in yellow at the start of the status bar when a command is still to be run; nothing is shown when all is up to date. The health gives the reason and the command to copy.

| Indicator | Command to run | When it appears |
|---|---|---|
| `UPD-SYS` | `system-hardening.sh --update` | new version, settings changed, or `--update` interrupted |
| `UPD-NGX` | `nginx-hardening.sh --update` | the same reasons, or nginx files changed since then (1.326); only when nginx is installed |
| `UPD-CFG` | `pve-config-sync.py --guests N`, on the Proxmox host | common files of `/etc/default` are missing, or the host has checked nothing for 2 days |
| `UPD-SVC` | the command shown (`--install-timer` or `--install-service` of the program) | an installed systemd service does not have the settings that the program would write today (1.327) |

The comparison uses the trace left by the last `--update` in `/var/lib/nginx-tools/updates`. There is none the first time: the first two indicators stay until the next `--update`. A changed comment does not count. nginx files followed (1.326): `nginx.conf`, `conf.d/*.conf`, `sites-enabled/*` and `/etc/bigbluebutton/nginx/*.nginx`, changed, added or removed, for example by `bbb-install.sh`. The `snippets` are not (our programs rewrite them), nor the settings of fail2ban: use `--check` for that. It starts with the first `--update` run with this version. `UPD-CFG` needs `pve-watch.py` or `pve-config-sync.py` to run on the Proxmox host (`--install-timer`).

## Analysis of the problems raised (z key, 1.163)

Press **z** in the live stream: the program analyzes what the dashboard counted since its start and prints, for each problem, the evidence, the probable cause and what to do. You no longer need to copy the logs to have them explained.

1. **Details read in the logs**, only for the problems raised: the Odoo traceback that follows each ERROR / CRITICAL message (the Odoo logfile, otherwise the systemd journal a few seconds around its time: exception, module of the last frame) and, for the URLs that answer 4xx, the status codes, the referers (the page that holds the dead link) and the User-Agents of the nginx access logs.
2. **Rules** (apps/_advisor.py): 5xx errors (Odoo did not answer, or an exception in a module), 404 on pages of sitemap.xml (real page gone, truncated link, or false alarm of a language code alone that the site does not offer), repeated 404 outside the sitemap (unpublished product, dead internal link), `sitemap.xml` refused or missing, known Odoo messages (`.map` source maps, "called ignoring args", expired live chat guest, "Exception during request handling" explained by its traceback), concurrent update failures, failed e-mails (SMTP codes 452, 503, 550), slow requests (SQL, Python or cold cache), addresses to ban (key `b`: the white list and the score of nginx-log-audit.sh decide, CDN relays are never proposed), account forms, latency measured on too few requests.
3. **Continuous improvement**: each analysis is kept in `advisor-history.json` (state folder of the program: `APP_LOG_LIVE_STATE_DIR`, otherwise `/var/lib/app-log-live`, otherwise `~/.cache/app-log-live`; mode 600; 200 analyses and 90 days at most). Each problem is tagged **[new]**, **[recurring: N analyses in a row]**, **[back]** or **[no new occurrence since the last analysis]**; the problems that disappeared are listed as **resolved**, and the problems seen most often come first in "to fix first".

Severity: ✖ problem, ⚠ to look at, ℹ information. Nothing is modified on the server: the logs are only read, and the only file written is the history.

1.164: in the comparison with sitemap.xml (health, `--log-chk-sitemap`), a first segment of two letters is removed as a language prefix only when it is a code of ISO 639-1 (`/fr`, `/es`, `/fr_CA`...). Before, `/ev` (a truncated `/event`) was compared as the home page and counted as a 404 "in sitemap.xml".

### Over several weeks: --advise (1.165)

```
sudo app-log-live.py --advise          # the last 14 days (or the value of --days when it is given)
sudo app-log-live.py --advise --days 1 # 1 day (1.175; before: 14 days, --days only set the sign-in history)
sudo app-log-live.py --advise 30       # the last 30 days
sudo app-log-live.py --advise --since 2026-10-01 --until 2026-10-31
```

The same analysis as the z key, without the live stream: the logs of the window are read without being shown (this can take a few minutes for several weeks), then the analysis is printed. The rotated nginx access logs of the window (`.1`, `.2.gz`...) are read for the referers. Each run is kept in `advisor-history-advise.json` (separate from the history of the z key, whose windows are not comparable), so that two runs a week apart say what is new, recurring or resolved. With `--summary`, the session summary follows. 1.166: the window is read about 15 times faster (20,000 lines in 8 s instead of more than 2 minutes on the test machine) and with the lowest priority (nice 19, idle disk class), so the analysis never slows Odoo down: the lines are counted without being formatted or translated, and the names (DNS, RDAP, country) are looked up at the end only for the addresses the analysis shows. Without sudo, the systemd journal and `/var/lib/app-log-live` may not be readable.

1.168: while the window is read, the error output shows the progress: the share of the window already read, the date reached, the lines read per second and the time left (one line rewritten in place on a terminal, one line every 30 s otherwise), then each step of the analysis (names of the addresses, Odoo tracebacks, nginx logs, service journal, database, answer of the site, rules) with the time since the start.

### Details checked and corrections (1.167)

For each problem, the analysis now checks the facts itself instead of only pointing to a tool (read-only):

* **Slow requests**: the workers and limits of `odoo.conf` (`workers`, `max_cron_threads`, `limit_time_cpu`, `limit_time_real`, `limit_memory_*`), the processors and memory of the machine (those of the container), compared with the Odoo deployment guide ((2 x CPU) + 1 workers at most, about 325 MB each); the busiest hours; the requests that came in the 10 minutes after a start of Odoo (cold cache).
* **Odoo unreachable from nginx**: the lines of the nginx error log are no longer counted as Odoo errors nor as failed e-mails; they are grouped and compared with the starts and stops of the service (its journal) and its state now.
* **Odoo exceptions**: the exception of every occurrence (not only the last one), the module of the last frame; known causes (VAPID key of the push notifications, access rights, deleted records, memory, timeouts...).
* **5xx errors**: grouped by page, with the traceback logged at the same second and the addresses; a vulnerability scanner (quotes, brackets, « zqzz ») is recognized.
* **Failed e-mails**: the database decides (state of the mail queue, causes, outgoing servers): a count of the journal that the database does not confirm is shown as information.
* **404**: the answer of the site now, the event or product of the number in the address (published, archived, deleted), the web page and a similar one, a redirect already defined; the referers of the site itself (with or without www) are recognized.
* **Account forms**: forms really sent (POST) or only shown (GET), sign-up free or on invitation, portal accounts created in the window.

With **`--apply`** (with `--advise`, on a terminal), the corrections are offered one by one after the analysis, one question each: ban the addresses through `nginx-log-audit.sh --ban` (it investigates each address, checks the white list and its score, and asks its own confirmation), open `odoo-mail-retry.py` for the failed e-mails (it lists them and asks before resending), warm Odoo up with `odoo-warmup.py` after a restart. Nothing is done without a « yes », and `odoo.conf` is never modified.

### Address of the sitemap (1.309)

No address is written in the program: on an Odoo server the site is found in nginx (`server_name` of the blocks that serve the application, without those that only redirect), and the start line "Sitemap checked: ..." gives the address. With several names, the one of `web.base.url` is taken when nginx serves it here, otherwise an https name, `www.` first. `SITEMAP=https://...` or `--sitemap` gives another address. On a server without Odoo (BigBlueButton, YunoHost, Proxmox host) no sitemap is read; as root in a terminal, the program offers once to write `NO_SITEMAP=yes` in the configuration.

### New portal accounts (1.308)

`app-log-live.py --advise --days 30` (also the `z` key and `--export-ai`) lists the portal accounts created in the window: date, number, name, e-mail, last sign-in. An account that "NEVER SIGNED IN" is not always a robot: "same name as #955" is often a person who made a mistake in the address and started again. With `--no-anonymize` the real names and e-mails are shown, otherwise pseudonyms.

### Daily check: --export-ai (1.178)

```
sudo app-log-live.py --advise 1 --export-ai                 # file export-ai-HOST-YYYYMMDD-HHMMSS.md in /var/lib/app-log-live
sudo app-log-live.py --advise 1 --export-ai /root/export.md # file of your choice
```

After the analysis, one Markdown file without colors (mode 600) holds what is needed to have the summaries and the analysis checked: the window really read (oldest line and first request), the **consistency checks** the program makes on its own figures (an impossible mean, two counts that should agree are marked `[ATTN]`), the whole summary of the dashboard, the analysis, the **timeline** of the window (starts and stops of the service, interruptions seen by nginx, Odoo errors, slow requests, bans, failed e-mails, kernel messages about the memory, scheduled actions) and the main counters in JSON. When `--anonymize` is active (the default), the file has the same pseudonyms as the screen: one address always has the same pseudonym, the check stays possible. With the z key of the dashboard, the file is written too when the option is given. Configuration key: `EXPORT_AI` (`yes` = default file, or a path).

### Findings checked by an administrator: --ack (1.180)

```
sudo app-log-live.py --ack a1b2c3 --ack-note "a volunteer, loop of the Odoo web client"   # code shown after the title of the finding
sudo app-log-live.py --ack-list                                                        # what is checked, by whom, until when
sudo app-log-live.py --unack a1b2c3
```

Every finding of the analysis shows a 6-character code after its title. An administrator who checked a finding (for instance the looping calls of a volunteer's tab) marks it with `--ack`: the analysis and the export then list it apart, out of the summary ("Checked by an administrator"), for 30 days (`--ack-days`, key `ACK_DAYS`). The finding comes back by itself when its count more than doubles. The file is `acknowledged.json` in the state folder (mode 600).

**Odoo device log** (`res.device.log`, Odoo 17 and later): the analysis looks up whose session runs from the addresses that loop or that it proposes to ban. The session of a user of the site is shown (name, login, device, last activity); a loop of their tab becomes information, and an address where a user of the site has a session is never proposed for a ban.

### What 1.181 changes

* **Odoo in memory and odoo.conf**: Odoo reads its configuration only when it starts. The environment and the analysis say when Odoo started, how many processes run (and how many the configuration gives), the command-line options (run.sh) that override odoo.conf, and the values of odoo.conf changed since the start, so not in effect until a restart. A copy of odoo.conf (without passwords or keys) is kept at the first analysis after each start (`odoo-conf-snapshots.json`, mode 600).
* **Odoo system parameters** shown directly (no need to open Settings > Technical): `mail.session.batch.size`, `mail.mail.queue.batch.size`, `mail.mail.force.send.limit`, `web.base.url`... with "(not set: Odoo default)" when they are not set.
* **Server name** in the journals: `app-log-live-HOST-YYYY-MM-DD.log` and `.html`, header "server HOST", export `export-ai-HOST-...md`. The former files are still purged.
* **nginx times**: with the format of nginx-hardening.sh 2.83 (`rt=`, `urt=`, `us=`), the time of all requests (static files included) is summarised.
* **PostgreSQL**: values with their unit (16384 8kB = 128 MB); disks counted once per file system; backups (odoo-backup.service) in the timeline.
* **Pages by language**: the pages asked by this server (probes, warm-up) no longer count.

### What 1.179 changes

* **This server is no longer a visitor**: the pages asked by app-health-check.py or odoo-warmup.py (addresses of this server) no longer count in the site visits (on DEV, 2 of the 10 "visitors").
* **--advise**: the latency verdict says that the disks are not measured (they are sampled live only) instead of "let it run a few hours"; the nginx access logs are read up to 200 MB per file for the details (account forms).
* **Service journal**: the lines written by Odoo itself (an auto_backup that starts) are no longer starts of the service; they appear in the timeline.
* **Analysis**: an upcoming event "ends on" (instead of "ended on"); known warnings "No CSRF validation token" and "dbfilter rejects it"; e-mails refused by a limit of messages per SMTP connection (452 4.4.5): track `mail.session.batch.size`; number of recipients and e-mails older than the window reported; push duplicates that came right after a retried conflict (two tabs at the same time).
* **Memory risk**: same calculation as step 6 of nginx-hardening.sh 2.82 (workers + cron + gevent, reserve outside Odoo of at least 15 %, 10 % margin).
* **--export-ai**: new section "Environment of the server" (Odoo version, settings of odoo.conf and PostgreSQL, memory of the server and of the Odoo service with its peak, disks, load, timers of the suite).
* **Configuration**: new keys COUNTRY, EXCLUDE_COUNTRY, NO_HOSTNAME, NO_HTML_JOURNAL, UTC; BUFFER, DISPLAY_HOST, HIDE_USER_AGENT, NO_SITEMAP, REQUEST_LENGTH, SITEMAP and STATUS_EVERY (already read) are now in the template.

### What 1.178 changes in the analysis and the summary

* **Latency**: the websocket connections (chat) kept open for hours no longer count in the means nor in the share of PostgreSQL: the "means of 20 s" with a median of 0.02 s and the "PostgreSQL 0 %, Python 100 %" came from them.
* **Push subscriptions already registered** (`bad query` on `mail_push_device`, warning "The endpoint must be unique"): a harmless unique violation, counted apart; no longer an Odoo error, the health no longer turns to "problem" and the status bar counts like the summary.
* **Source maps (.map) of old assets** (`.map should have been generated through debug assets`, 1.331): asked by a robot or by the developer tools of a browser. Odoo answers 404 and the pages do not need them: counted apart, without effect on the health.
* **Connections closed before the answer of Odoo** (`Invalid HTTP method: '\x82\x81...`, then `BrokenPipeError` in gevent): the browser left the live chat while Odoo was not answering; harmless, counted apart, the trace is shown in one line. Many at the same time: look for a saturated disk (backup of a VM on the Proxmox host).
* **Addresses banned by fail2ban during the period**: a line of its own in the summary and the analysis ("Banned addresses seen" only counts the requests of addresses already banned).
* **Countries**: the full name follows the code ("CD (Democratic Republic of the Congo)") in the visitors' countries, the requests by name, the addresses of the summary and of the analysis (not for known people nor the team).
* **Odoo unreachable**: length of the interruption, requests answered 502/503/504 during that time, reason of the stop read in the service journal (oom-kill, status=9/KILL); an interruption over for more than one hour, Odoo running again, becomes information.
* **Memory risk**: (workers + cron) x limit_memory_hard compared with the memory of the server (or the limit of the container), with the processes killed for lack of memory and the kernel messages.
* **One address asking the same page in a loop** (a back-office tab left open, a script): count, answer codes, valid or refused session.
* **Failed e-mails**: each one with its date and time, subject, recipients and full reason, solution tracks according to the reason (authentication, sender refused, address that does not exist, server unreachable...), and two identical outgoing servers reported.
* **Slow requests**: the detail of each (time, address, SQL and Python time), the simultaneous slow requests (a lock or a background task rather than a missing index) and the scheduled actions that ran at that time.
* **Account forms**: an address is "known" only when a person signed in from it (before: any address with a name, even a hosting provider); portal accounts created with their date and whether they signed in since.
* **Cause (confirmed)**: when the cause is proven by what was read (PostgreSQL message, database, service journal); otherwise "Probable cause".
* One **raw example** of each grouped Odoo error (the grouped message replaces the numbers by N).

## Dashboard: what 1.169 changes

* With `--log-merge`, the line of nginx and the line of Odoo of one request make one line; the Odoo times (SQL queries, SQL time, Python time) of that line are now counted: before, the slow requests, the latency and the most SQL queries of the dashboard only saw the Odoo lines that had not found their nginx partner (67 requests measured for 2,603 seen).
* The slow requests of the 10 minutes after the start of Odoo (cold cache) are shown but not counted in the health; the probes of this server (`app-health-check.py`) are named as such: they measured the slowness, they did not cause it. The state of the server "right now" is used to explain slow requests only if they are less than 5 minutes old.
* "Odoo unreachable from nginx" counts interruptions (errors less than 5 minutes apart): one short interruption (a restart) is "to look at", several or one longer than 15 minutes are a "problem", with the start of Odoo.
* "Automatic monitoring (web-monitor.py): last run N h ago" when the last run is more than 48 hours old: its timer is stopped or failing.
* Counts without plural markers: "requests: 4 · addresses: 1".

## Recording a test (R key)

To analyze a test of the site (an abandoned survey, a registration, a talk proposal...) without the noise:

1. Press **R** in the live stream: a label is asked (for example `survey-abandoned`, Enter = none).
2. Make the test. While recording, **REC** is shown in red at column `$COLUMNS - 4` of each line.
3. Press **R** again: the recording stops and the `.tar.xz` archive is created in the background. Its path is shown on the line « Archive to send for analysis ».

While recording, **N** marks the steps of the test: N asks for a description and starts a step, N again ends it (for example « registration », then « survey abandoned »). The steps (start, end, duration, description) are listed in `steps.txt` of the archive and in `records.log`. A step still open when the recording stops is closed at that moment.

The archive holds: `README.txt` (local and UTC times, missing sources), `records.log` (the lines of the test, without robots, static files, websockets or local probes), `stream-all.log` (every line, with its category), `raw/` (complete extracts of nginx, Odoo, fail2ban and the systemd journal over the window), `network/` (connections of the web and Odoo ports), `db/` (PostgreSQL activity, `ir_cron` locks, snapshots of the survey, registration, e-mail and page tables), `context/` (service and Odoo settings without secrets, modules).

IP addresses, e-mails, known names and tokens are replaced by stable pseudonyms before they are written. The database is only read, in read-only transactions.

**Recording requirements (1.100)**: the `psql` client (package `postgresql-client`) and access to the Odoo database are mandatory; without them the recording is refused with a message (the PostgreSQL samples show the writes and the locks). The program can run without root: PostgreSQL is then queried through `sudo -n -u postgres`, and the advanced commands (fail2ban-client, ipset, journalctl) through `sudo -n`. These sudo rules must be allowed without password for the account running the program. The archive also records the system context (root or not, operating system, tool versions).

Without a keyboard: `--record-test-log MIN` records MIN minutes from start-up, writes the archive, then exits. `--record-max MIN` (key `RECORD_MAX`, 60 by default and at most; 0 is refused) stops a recording by itself. `--steps-line` (key F) shows all the steps of the recording on one white line, updated at each step (screen only).

## Latency: is it the disk?

Every 30 seconds a light sampler reads the kernel counters (no command): processor, waiting time (PSI) for the disk / processor / memory - the *container's own* cgroup when running in an LXC container - , and the disks' % busy and wait per operation. Each Odoo request (SQL time + Python time of its journal line) is filed in the bin of its hour, "disk busy" or "disk calm". Press **Y** (or Ctrl-G at level 6 and more) after a few hours: the verdict says whether the disks slow the requests (SSD justified), only at times (startups, backups), or not at all (SATA enough), with the per-hour table at level 8. Inside a container the disk counters can be partial: run `host-perf-audit.py` on the Proxmox host for the real disks.

## Design rules worth knowing

* A slow lookup never holds back a fast one: fast path (this server, a known person, the team) makes no outside call; DNS, owner and country run in separate threads. Names of people depend only on PostgreSQL (read-only, cached).
* Odoo logs no session end: "connected" means active within `--idle` minutes.
* The event time comes from the log line, never from the machine time zone.
* Daily colored logs go to `/var/log/app-log-live/` (root) or `~/.local/state/app-log-live/` (mode 600, 30 days; `--log-dir`, `--log-keep-days`, `--no-log-file`).
* By default on a terminal, a log line wider than `$COLUMNS - 10` columns (`--truncate N`: N columns) is shortened to "start ... last two words", so the end of a long URL (and a `[banned: ...]` label) stays visible; `--no-truncate` shows whole lines. Menus and reports are never cut; the daily log keeps the whole lines.
* One log line out of 10 is underlined, to follow a line across a wide screen (`--underline N`, `UNDERLINE=N`; `--no-underline`: none). The `U` menu key asks for N; `C` saves the value into the configuration file, like the other settings.
* `--min` is on by default: no database name, no « werkzeug », no fetchmail lines except errors (`--no-min` or `MIN=no`: everything).
* Configuration values are written in English only: `yes` / `no` (French `oui` / `non` are still read, with a warning asking to replace them).
* By default on a terminal, IP addresses and e-mails are shown as stable pseudonyms (`IP-4f2a9c`, `usager-9c1e03@anonyme.invalid`); `--no-anonymize` shows the real values. Names of people stay; the daily log keeps everything. A pipe or another program reading the output always gets the real, whole lines.
* A sent e-mail is shown as "E-mail #N sent to NAME - « subject »", even when Odoo deleted it right after sending (auto_delete).
* "Who is connected now" gives each SSH account with its number of sessions (`ana x2, root x1`, sftp included); the RLQ* groups are shown on 4, 2 or 1 column(s) depending on the terminal width.
* Key **I**: registrations grouped by event, then by ticket, with **the survey of each ticket** (counts: confirmed, unfinished, without survey); an answer to another survey (last year's, a test, another ticket) is pointed out, never counted.
* A sent e-mail shows its recipient and subject: "E-mail #7573 sent to Ana Tremblay (a***n@...) - « subject » - registration ...".
* **Ctrl+C** during a program started from the menu (nginx-log-audit.sh, web-monitor.py...): one question only, at once.

## Time window, journalctl options and country filters (1.112)

* `-S` / `--since TIME` and `-U` / `--until TIME`: `YYYY-MM-DD [HH:MM[:SS]] [Z or +HH:MM]`, `HH:MM[:SS]` (today), `today`, `yesterday`, `now`, `@EPOCH`, or relative (`-2h`, `'-30 min'`, `'0.5 day'`, `'3 days ago'`). Local time, or UTC with `--utc`. A date alone covers the whole day (`--until` stops at the start of the next day). With the live stream, `--until` stops the program at that time.
* `--utc`: the times of the lines and the times given without a time zone are in UTC.
* `-n` / `--lines N`: alias of `--lines`, as in journalctl. `--no-hostname`: without the host name.
* `-g` / `--grep REGEX`: only the lines whose message matches. Case-insensitive unless REGEX has an uppercase letter (as journalctl).
* `--country CC,CC`: only the lines whose first address (the client) is in these countries. `--exclude-country CC,CC`: hides them. Two-letter codes, repeatable. An address of unknown country is hidden by `--country` and kept by `--exclude-country`.
* `--days` accepts fractions: `--days 0.1` = 2.4 hours of sign-in history.
* `-f` and `--no-pager` are accepted for journalctl compatibility (no effect).

Examples:

```bash
app-log-live.py -S '-2h' --utc -n 500          # last two hours, in UTC
app-log-live.py -S yesterday -U today -g error  # yesterday only, lines containing "error"
app-log-live.py --exclude-country US,CN         # hide the addresses of these countries
app-log-live.py --days 0.1 --no-follow          # sign-ins of the last 2.4 hours
```

## Status bar, refresh and print (1.113)

* **Status bar** (reverse video), after every N displayed lines (`--status-every N`, 100 by default; 0 = never): SQL injection attempts, 4xx and 5xx answers, banned addresses seen, slow requests (duration >= `--slow`) and the slowest one. The counters are cumulative since the last detailed report: **Ctrl-T** or **g** reset them. Colour: white = nothing to see; green = a little (4xx, a few slow requests); yellow = to look at (SQL injection, 5xx, banned address, many slow requests); red = investigate now (repeated injections, many 5xx or slow requests). 1.125: each figure has its own colour (green, yellow or red) according to its criticality, for example 5xx: 0 green, 1 to 4 yellow, 5 and more red. The bar is also shown once after the history, at startup (not with `--status-every 0`). 1.154: the line of column labels (HOUR, PROG, LVL, CC IP-BLOCK, HTTP, STA...) is shown again right after each status bar, aligned on the last request line; "CC IP-BLOCK" sits over the country code and the name (or the address), with or without `--min`.
* **f** (refresh): the last lines of the buffer are displayed again with the current options (addresses, DNS, names, highlight, `--only`...). They are not counted again and not written again to the daily journal.
* **P** (print): the last lines of the buffer (`--buffer N`, 200 by default; 0 = none) are written to a file, colors kept (`less -R file`). The program asks for the number of lines and the file name. The file is created with mode 600: it holds addresses and names.
* **Y**: latency report (formerly the P key).

## nginx logs in the same stream (1.116)

The access and error logs of the site (`ACCESS_LOGS` and `ERROR_LOGS` of the application profile, in `/var/log/nginx`) are read
with the application log. Their lines get the same prefix and the same columns as the Odoo lines (local date and time, host, program
`http`, level, country and address, name). They are hidden by default on an Odoo server.

- `--log-nginx` (or `LOG_NGINX=yes` in the configuration file) shows them from the start.
- `--log-merge` (1.123): the nginx line and the Odoo line of the SAME request (same URL and status, within 5 seconds) are shown as ONE line, with the SQL queries and the times of Odoo. Since 1.153, a 304 of nginx (it answered the browser's conditional request itself) merges with a 200 of Odoo, and a 499 of nginx (the client left before the answer) with any status of Odoo; the merged line keeps the status of nginx, the one the browser got. It needs `--log-nginx`; an nginx line still waiting for its Odoo line after 8 seconds is shown alone. Configuration key: `LOG_MERGE`.
- `--status-header` (1.123, 1.125): the time stays at the start of each line; the date (without the time) and the host name are shown at the start of the status bar (date and host of the last line). Configuration key: `STATUS_HEADER`.
- `--config-merge` (1.125): rewrites the configuration file read (the one given with `-c FILE`, otherwise the last one read) from the NEW default configuration (example of the current language), keeping the values set in the old file. The old file is first copied to `FILE.bak-YYYYMMDD-HHMMSS` (local time). The keys unknown to the program are listed and left out. The program then exits.
- Display (1.123): the level is written in 4 characters (`ERR`, `WARN`, `CRIT`, `DBUG`, `INFO`), the protocol as `H1.1`, and a shortened line is marked with `…`. 1.124: the status bar gives the 4xx and 5xx answers by code (403, 404, 500...).
- The key `x` shows or hides them on the fly, from the next line on (the menu `?` says whether they are shown). Hidden lines are not
  counted and not looked up. Lines read while they were hidden are not shown later.

```
app-log-live.py --log-nginx                      # live: Odoo and nginx together
app-log-live.py --log-nginx --no-follow -S '-1h' # the last hour of both, then stop
app-log-live.py --log-nginx -g ' 404 '           # the 404 answers of nginx and of Odoo
```

- The start message names the nginx files read, and whether they are shown.
- `-S`, `-U` and `-g` apply to the nginx lines too (the application lines are already filtered by journalctl).
- A nginx log that is silent does not hold back the Odoo lines: it is waited for `APP_LOG_MERGE_WAIT` seconds (30 by default),
  then it is not waited for again until it speaks.
- The merge is done by `apps/_logs_merge.py`, which can also be run alone (`--help`, `--version`).
- BigBlueButton: its nginx lines were already shown and stay so.

## Administration access (ADMIN, 1.307)

When following live, each machine shows its own administration access in the stream, on an `ADMIN` line, the last 24 hours first:

- SSH logins and logouts, with the network of the address: Tailscale VPN, local network, this machine, or Internet outside the VPN (in orange, and kept in the alert history when the white list does not name the address);
- on the Proxmox host: logins to the web interface (port 8006) with their address, refused logins, consoles opened from the web interface on a container, a VM or the host, and consoles opened from a terminal of the host (`pct enter`, `pct console`, `lxc-attach`, `qm terminal`). A console opened from the host gives one line, when it closes, with its start, its end and its duration; when it lasts more than 5 minutes, a line "Console still open" shows it before (1.325).

The information is aligned in columns: action, account, address (or container, VM), method, network, name of the address. The name comes from the white list or the places file; for a Tailscale device, its name in `tailscale status` is added when it is not already there (1.315). On the Proxmox host, which has no application, `app-log-live.py` without option shows only this access, with the full date and a line of titles. The SSH logins of the host to the machines (the log collection, for example) appear in the stream of each machine. A login to the web interface joins two traces (1.328): the account and the result come from the journal of pvedaemon, the address comes from `/var/log/pveproxy/access.log`. The page renews its session every 15 minutes: line "Session renewed". An empty or old access log only means that nobody opened the interface: the program then shows the date of the last visit. When this log has really stopped, the line of the login says so, in orange ("address unknown: access.log is no longer written"); `systemctl restart pveproxy` starts it again, without touching the containers or the VMs.

### Why an HTTP error, and what to configure (1.319)

An answer of 400 and above has its cause at the end of the line: `401 ... /rlq/session/check <- normal: check without sign-in`. An expected answer is orange, not red. The summary (Ctrl-C, `--summary`) has a section **HTTP errors: cause and what to do**: the number, the cause, the pages, and the setting to change. The 404 keep their own tags.

Examples for `/rlq/session/check` (module `rlq_session_check`, reserved links of `nginx-link-page.sh`):

| Code | Cause | To do |
|---|---|---|
| 401 in HTTP/1.1 | check of `nginx-link-page.sh`, run every hour by `web-monitor.py` | nothing: 401 is the right answer |
| 401 in HTTP/1.0 | visitor not signed in who opens a link reserved to the members | nothing: he is sent to the sign-in page |
| 403 | member signed in, but not in the group | add the person to the group, or correct `LINK_n_ACCESS` |
| 5xx | Odoo does not answer nginx | check Odoo and `SITE_ODOO_CHECK_URL` |

The causes and the settings are in `apps/_http_causes.py`.

## Options
* **1.114 - status bar details**: the bar also names the three addresses with the most problem lines (`top IP`), only when addresses are displayed (`--show-ip`, or the **H** key); otherwise it says they are hidden. The first time the bar turns red, one beep and one red **ALERT** line are shown; the alert is given again only after **Ctrl-T** or **g**.
* **1.114 - configuration file**: `BUFFER=` (`--buffer`) and `STATUS_EVERY=` (`--status-every`) can be set in `/etc/default/app-log-live.conf` or `~/.app-log-live.conf`. The command line keeps priority.

* **1.156 - system column**: the User-Agent gives `AND`, `IOS`, `WIN`, `LIN` or `MAC`; without a system, the program that makes the request: `CUR` (curl), `PYT` (Python), `WGT` (wget), `GOL` (Go), `JAV` (Java), `PHP`, `NOD` (Node.js), `RUB` (Ruby), `PER` (Perl); `OTH` for any other User-Agent.

* **1.157 - account forms**: a request to `/web/reset_password` or `/web/signup` (with or without a language prefix) is shown in **red reverse video** only from the 4th request of the same address (1.174; one to three requests keep the normal style of the login pages). The summary (Ctrl-G, Ctrl-T, Ctrl-C) adds the line "Account forms": number of requests per address (first five) and per page. A robot that follows the links of the login page reads them without submitting anything; this mark shows an address that asks for them in bursts.

* **1.158 - errors only**: `--errors-only` (`ERRORS_ONLY`) or the `X` key (toggle) shows only the errors and the suspicious requests: HTTP code 400 and above, suspicious request, Odoo WARNING / ERROR / CRITICAL, traces, failed logins. Normal transactions (2xx, 3xx, INFO) are hidden. At startup (at least 3000 lines of history read) and each time `X` switches it on, the **last 100 errors** are shown first. The summary counts only what is displayed.

* **1.159 - robots**: the system column shows `BOT` (magenta) for a robot that gives its name in its User-Agent (Googlebot, Amazonbot, SemrushBot, NVIDIABOT, facebookexternalhit...), checked before the system; the programs `CUR`, `PYT`, `WGT`, `GOL`, `JAV`, `PHP`, `NOD`, `RUB`, `PER` are shown in **bold yellow** (script tool). A **403 produced by a refused robot** (list of `bot_blocker.conf`, `[BOT]`) is not critical: the URL is shown in yellow, without reverse video; a request for a sensitive file keeps its reverse video.

* **1.160 - startup and backslash**: the startup lines (nginx logs, Odoo service, sign-in history, modules PostgreSQL warning, colour legends, banned addresses, screen, daily log) are in the `?` key and no longer on screen; the line "Startup information: press ?" is removed. A request with a backslash (`register%5C` in nginx, `register\\` in Odoo) is seen as the same request and merges into one line.

* **1.161 - themes**: `--theme N` (0 to 4) or `THEME` in the configuration: every color is replaced by the nearest one that reads on the chosen background (see `00-overview.md`).

<!-- AIDE:DEBUT -->
```text
                       [--install-service] [--live] [--show-routine] [--show-day [DATE]]
                       [--uninstall-service] [--alert-history] [--accentuate-group NAME]
                       [--changelog] [--color WHEN] [--ack CODE] [--ack-days N] [--ack-list]
                       [--ack-note TEXT] [--apply] [--advise [DAYS]] [--unack CODE] [--cms CMS]
                       [--connections PCT] [-c FILE] [--config-merge] [--chime [N]] [--days N]
                       [--diagnose] [--diagnose-host NOM] [--disk-min GB] [--dns-max [N] |
                       --dns-max-truncate [N]] [--domain-alias DOMAIN=TAG]
                       [--url-alias PATH=SHORT] [--exclude-ip IP,IP] [--export-ai [FILE]]
                       [--health MIN] [--hide-addons] [--hide-ip] [--highlight WORDS] [--idle MIN]
                       [--lang LANG] [--level N] [-n N] [--log-dir DIR] [--log-keep-days N]
                       [--log-nginx] [--menu] [--min] [--modules] [--modules-custom]
                       [--modules-latest [N]] [--modules-startup] [--modules-sort KEY]
                       [--namespace NAMESPACE] [--no-cache] [--watch [TEXT]] [--no-ban-prompt]
                       [--errors-only] [--no-banned] [--hide-bots] [--accounts-only]
                       [--warmup-lines] [--visitor-report MIN] [--only TEXT] [--profile [SECONDS]]
                       [--show-ip] [--slow SECONDS] [--steps-line] [--summary] [--not-found]
                       [--suspect] [--no-follow] [--no-history] [--no-keys] [--no-log-file]
                       [--no-html-journal] [--no-isp] [--hide-user-agent] [--display-host]
                       [--request-length] [--no-user-agent] [--no-presence] [--record-max MIN]
                       [--record-test-log MIN] [--rate-limit IP] [--recap SEC]
                       [--removed-pages PATH,PATH] [--report-err] [--service SERVICE]
                       [--sitemap-historic SOURCE] [--sitemap-history-file FILE] [--sitemap URL]
                       [--no-sitemap] [--log-chk-sitemap] [--theme N] [--time-report [MIN]] [-v]
                       [--truncate [N]] [--no-min] [--no-truncate] [--no-anonymize]
                       [--no-underline] [--underline [N]] [--buffer N] [--status-every N]
                       [--country CC,CC] [--exclude-country CC,CC] [-f] [-g REGEX] [--no-hostname]
                       [--log-merge] [--status-header] [--no-pager] [-S TIME] [-U TIME] [--utc]
                       [--version]

Real-time application log: local ISO time without duplicates, each IP address replaced by the name
of the person already signed in (otherwise DNS name, otherwise owner of the address block),
presence of people, colors.

options:
  --accentuate-group NAME
                        Odoo contacts with the contact TAG NAME (e.g. Staff-2026) shown in bold
                        white on dark blue; the tag must exist, otherwise stop
  --accounts-only       1.191: only the lines of the addresses from which an Odoo account logged
                        in (history and live); lines without an address stay; everything stays
                        counted; g key to switch; ACCOUNTS_ONLY
  --ack CODE            Mark a finding of the analysis as checked by an administrator (CODE: the 6
                        characters shown after its title, e.g. [a1b2c3]); it is then listed apart,
                        out of the summary, until --ack-days, and comes back if its count more
                        than doubles; repeatable; then exits
  --ack-days N          With --ack: days during which the finding stays checked (default: 30)
  --ack-list            List the findings checked by an administrator (code, note, by, until),
                        then exit
  --ack-note TEXT       With --ack: why it is fine (e.g. 'a volunteer, loop of the Odoo web
                        client')
  --advise [DAYS]       Analysis of the problems of the last DAYS days (without a value: --days if
                        given, otherwise 14), like the z key: the logs are read without being
                        shown, then the problems, their probable causes and the recommended
                        solutions are printed, compared with the previous --advise runs; --since /
                        --until choose another window
  --alert-history       Alert history of the last --days days (default 7), by web-monitor.py
                        --alert-history: attacks, stops of Odoo, nginx, PostgreSQL and problems
                        seen live by this program (key !), alerts of web-monitor.py, bans and
                        lifts, refusals of the gate; then exit
  --anonymize           By default on a terminal: IP addresses, e-mails, identifiers and tokens
                        shown on screen replaced by stable pseudonyms (IP-4f2a9c,
                        usager-9c1e03@anonyme.invalid; names of people: membre-4f2a9c, team
                        labels: equipe-4f2a9c); the daily log keeps everything. A key: on / off on
                        the fly; ANONYMIZE key; --no-anonymize: real values
  --app NAME            Application behind nginx (profile apps/NAME.conf: odoo, bbb…) — detected
                        automatically by default
  --apply               With --advise: after the analysis, offer the corrections one by one, one
                        question each (ban the addresses with nginx-log-audit.sh --ban, which
                        checks the white list and its score; open odoo-mail-retry.py for the
                        failed e-mails; warm Odoo up with odoo-warmup.py); terminal required
  --bbb-events          BigBlueButton: show only the events of the people and of the meetings
                        (joins, leaves, raised hands, documents, meetings started and ended), one
                        short line each; the other lines are hidden
  --buffer N            Last displayed lines kept in memory for the f key (displayed again with
                        the current options) and the P key (printed to a file): 0 = none (default:
                        200)
  --changelog           Show the change log
  --chime [N]           Beep (in byobu/tmux too: see the tips shown) when a displayed line is an
                        error: 0 = any error (4xx, 5xx, Odoo ERROR), 1 = 4xx, 2 = 5xx and 4xx (0
                        without value)
  --cms CMS             Site CMS: odoo (/wp-admin, xmlrpc.php, *.php… are suspect), wordpress
                        (normal pages) or auto (default: a wp-config.php under /var/www, /srv,
                        /opt…)
  --color WHEN          Colors: auto = on a terminal only (default); always = in a pipe or a file
                        as well (--color always | less -R); never = none (COLOR in the
                        configuration file or in app-default.conf)
  -c, --config FILE     Configuration file to read ALONE (otherwise: /etc/default/app-log-
                        live.conf, then the personal file .app-log-live.conf; options in
                        UPPERCASE: APP, CONNECTIONS, DAYS, DNS_MAX, ERRORS_ONLY, HEALTH, HIDE_IP,
                        IDLE, LANGUAGE, LINES, LOG_DIR, LOG_KEEP_DAYS, LOG_MERGE, LOG_NGINX, MIN,
                        NAMESPACE, NO_BANNED, NO_BAN_PROMPT, NO_CACHE, NO_HISTORY, NO_ISP,
                        NO_KEYS, NO_LOG_FILE, NO_PRESENCE, NO_USER_AGENT, RECAP, SERVICE, SLOW,
                        STATUS_HEADER, THEME, VERBOSE)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --connections PCT     Every minute, WARNING in the stream when a connection limit (Odoo chat /
                        websocket, HTTP, PostgreSQL, nginx) is used at PCT % or more, with the
                        setting to change (default: 80; 0 = never)
  --country CC,CC       Show only the lines whose first address is in these countries (two-letter
                        codes such as CA,FR; repeatable). Lines without address are hidden
  --daemon              Service mode (started by the systemd service app-log-live, see --install-
                        service): no screen and no keyboard, the live stream (with the nginx logs)
                        is written to the daily log and the problems to the alert history,
                        whatever the display filters
  --day-pager CMD       Command that shows a daily log with its colors (--show-day, key #;
                        default: less -R; less -r also keeps the colors)
  --days N              Days of sign-in history read from the log, fractions allowed: 0.1 = 2.4
                        hours (default: 0 = the whole history of the log)
  --diagnose            Site diagnosis (why the maintenance page shows: service, Odoo ports, nginx
                        upstream, firewall) and the versions of the nginx configuration with their
                        dates, then exits; code 1 if there is a problem
  --diagnose-host NOM   With --diagnose (or the D key): also check the certificate seen by the
                        Internet for this name (repeatable), even if it is served by ANOTHER
                        server
  --disk-min GB         WARNING in the stream when the free space of the logs' partition (Odoo,
                        nginx, systemd journal) falls below GB gigabytes (default: 5 ; 0 = never)
  --display-host        Show the host of the nginx lines (host=...) at the end of the line
                        (default: not shown)
  --dns-max [N]         Names column (DNS, person, place…) of N characters, never truncating a
                        longer name (default: 45 ; 20 without a value; by default names are cut at
                        45: this option removes the cut)
  --dns-max-truncate [N]
                        Names column of N characters, longer names are CUT at N (the last
                        character becomes « … ») (32 without value)
  --domain-alias DOMAIN=TAG
                        Show a short TAG instead of DOMAIN in the URLs, the names and the status
                        bar (example.org=EX: bbb.example.org is shown bbb.EX); several separated
                        by a comma, repeatable; display only, the logs are unchanged (also
                        DOMAIN_ALIAS of the configuration)
  --errors-only         Only the errors and the suspicious requests (HTTP 400 and above, Odoo
                        WARNING / ERROR, traces, failed logins), not the normal transactions;
                        starts with the last 100 errors found in the history (at least 3000 lines
                        read); key X to switch it on and off while running
  --exclude-country CC,CC
                        Hide the lines whose first address is in these countries (two-letter codes
                        such as US,CN; repeatable). Addresses of unknown country are kept
  --exclude-ip IP,IP    Do not show the lines of these addresses or networks (IP1,IP2,10.0.0.0/8);
                        repeatable
  --export-ai [FILE]    With --advise (or the z key): also write the summary, the analysis, the
                        timeline of the window and the consistency checks in one Markdown file,
                        without colors, to send for verification (default FILE: export-ai-HOST-
                        YYYYMMDD-HHMMSS.md in the state folder, mode 600; pseudonyms when
                        --anonymize is active)
  -f, --follow          Accepted for journalctl compatibility: the live stream is the default (use
                        --no-follow to stop after the history)
  -g, --grep REGEX      Show only the lines whose message matches this regular expression. Case-
                        insensitive unless REGEX has an uppercase letter (as journalctl)
  --health MIN          Every MIN minutes, IF something is wrong (5xx or Odoo errors, failed
                        e-mails, slow requests, greedy program), show the health and details in
                        the stream (default: 10; 0 = never)
  -h, --help            show this help message and exit
  --hide-addons         Hide the INFO lines of the Odoo modules (odoo.addons.*,
                        odoo.models.unlink, odoo.modules.registry), except errors (WARNING, ERROR,
                        traces), e-mails sent and generated files (PDF reports…); q key on the fly
  --hide-bots           1.191: hide the lines of the robots (robots.txt or sitemap requested,
                        robot name or User-Agent); they stay counted; p key to switch; HIDE_BOTS
  --hide-ip             Do not show the IP address in brackets after the name (default)
  --hide-user-agent     Do not show the User-Agent text of the nginx lines (the OS column stays)
  --highlight WORDS     Words highlighted in cyan in the displayed lines (comma = several; an ALL-
                        CAPS word, like POST, must be in caps in the line; others are case-
                        insensitive); 'none': no word; '+word' adds a word to the default list,
                        '-word' removes it (--highlight=+odoo,-POST). Default:
                        POST,webclient,discuss,avatar,20-ans,21-ans,portes,ouvertes,-2026-.
                        HIGHLIGHT key of the configuration file; key l of the menu
  --idle MIN            Minutes without activity before « no more activity » (default: 15)
  --install-service     Install and start the systemd service app-log-live (--daemon, started with
                        the server, restarted if it stops), then exit; root
  --lang LANG           Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --level N             Detail level of the dashboard and summary: 1 = one-line verdict … 5 = the
                        essentials … 9 = everything (default: 9; keys 1 to 9 on the fly)
  -n, --lines N         History messages shown before the live stream (default: 50)
  --live                Live follow on screen (the default); while the service app-log-live runs,
                        it writes the daily log and the alert history, this session only shows
                        (key #: the log of a day)
  --log-chk-sitemap     Report of the 404 answers of the nginx logs: the pages listed in the
                        sitemap (important), the paths refused on purpose and the others (never
                        existed); then exits
  --log-dir DIR         Folder of the daily log with colors (default: /var/log/app-log-live for
                        root, otherwise ~/.local/state/app-log-live; APP_LOG_LIVE_LOG_DIR, « off
                        »: none)
  --log-keep-days N     Daily logs kept N days, the oldest are deleted (default: LOG_KEEP_DAYS
                        from /etc/default/app-default.conf, otherwise 180 ; 0 = never)
  --log-merge           Show the nginx line and the Odoo line of the SAME request (same URL and
                        status, within 2 seconds) as ONE line: the nginx part, then the SQL
                        queries and the times of Odoo. Needs --log-nginx; an nginx line waiting
                        for its Odoo line is shown alone after 3 seconds
  --log-nginx           Also the nginx logs of the site (access and error) in the same stream, in
                        time order, with the same date and time prefix as the application
                        (LOG_NGINX in the configuration file)
  --menu                interactive menu of the common operations (dialog if installed; terminal
                        required)
  --min                 The minimum of information: without database name or « werkzeug », without
                        the fetchmail lines (except errors); default since 1.98 (MIN key; --no-
                        min: everything)
  --modules             Table of installed Odoo modules (name, version, state, modification and
                        creation dates, author), then exit; sort: --modules-sort; menu key M
  --modules-custom      With --modules (or the M key): only modules that are not by Odoo S.A.
  --modules-latest [N]  The N latest installed modules (default: 10), with the current Odoo
                        version, sorted by modification date, then exits; menu key L
  --modules-sort KEY    Module table sort: name, date (modification, newest first), created,
                        version, author or state; leading '-': reverse order (default: date).
                        MODULES_SORT key of the configuration file
  --modules-startup     At startup, first shows the tracking of custom (non-standard) modules (the
                        rlq* with their version, then the others not by Odoo S.A.), sorted
                        according to --modules-sort; L key to see them later
  --namespace NAMESPACE
                        Journal namespace (default: that of the service, detected)
  --no-anonymize        Show the real IP addresses, e-mails and names (cancels --anonymize)
  --no-ban-prompt       Do not offer to ban an address often banned (verdict « ban » of nginx-log-
                        audit.sh --investigate)
  --no-banned           No [banned: …] label (reads neither fail2ban nor the CrowdSec ipsets)
  --no-cache            Neither read nor write the permanent address cache (DNS name, block owner,
                        country: apps/_cache_ip.py)
  --no-follow           Show the last messages then stop (no live stream)
  --no-history          Do not read the sign-in history (people names learned only live)
  --no-hostname         Do not show the host name of the journal lines (as journalctl --no-
                        hostname)
  --no-html-journal     No HTML copy of the daily journal (app-log-live-DATE.html, lines cut to
                        140 characters)
  --no-isp              No outside request: no lookup of the address block owner or country
                        (rdap.org, whois)
  --no-keys             Do not listen to the keyboard (h: keys menu, ?: startup information,
                        Ctrl-G: dashboard, Ctrl-T: changes since last time)
  --no-log-file         No daily log (the live stream is written nowhere, except on screen)
  --no-min              Show everything: database name, « werkzeug », fetchmail lines (cancels
                        --min; MIN=no)
  --no-pager            Accepted for journalctl compatibility: the output is never paged
  --no-presence         No presence tracking (sign-ins, sign-outs, inactivity)
  --no-sitemap          No sitemap check: no tag column; the 404 pages are counted as before
  --no-truncate         Whole log lines on screen, even very long ones (cancels --truncate)
  --no-underline        No underlined line (same as --underline 0)
  --no-user-agent       Do not read the User-Agent in the nginx access log (robots are then
                        recognized only by name or robots.txt)
  --not-found           Only the requests answered with 404 (page not found); the summary lists
                        ALL these pages with their count. With --no-follow and --days N (or
                        --since), the whole period is read, rotated nginx logs included; otherwise
                        the last --lines messages
  --only TEXT           Only the lines that contain TEXT (name, address, URL, module…, case-
                        insensitive); repeatable: one OR the other
  --profile [SECONDS]   Sample the Python of the application (all the Odoo workers) for SECONDS
                        (default 60) with py-spy, installed if missing, without stopping it; then
                        shows where the processor time goes and which functions hold it, and quits
  --rate-limit IP       Detail of the 429 refusals (nginx rate limiting) of ONE address from the
                        nginx logs: URL, limit_req zone, peaks, effects, what to change; then
                        exits
  --recap SEC           When someone signs in, show again WITH their NAME their lines of the last
                        SEC seconds, shown above without name (default: 120; 0 = never)
  --record-max MIN      A test recording (R key) stops by itself after MIN minutes (default: 60; 0
                        refused, 60 at most); RECORD_MAX key
  --record-test-log MIN
                        Records a test without the keyboard: starts with the live stream, stops
                        after MIN minutes, writes the .tar.xz archive to send for analysis, then
                        exits (same content as the R key; folder: ~USER/app-log-live-records under
                        sudo, otherwise LOG_DIR/records)
  --removed-pages PATH,PATH
                        Pages removed from the site on purpose (also REMOVED_PAGES of the
                        configuration): a 404 there is a page to fix on the site (listed under key
                        *), not an attack and not counted in the health
  --report-err          Print at the end an error report to copy and paste (program, version,
                        server, failures, warnings)
  --request-length      Show the request length of the nginx lines (rl=) in its own column before
                        the GET (default: not shown)
  --service SERVICE     Systemd unit to follow (default: detected)
  --show-day [DATE]     Show the daily log of DATE (YYYY-MM-DD, or N = N days ago; default: today)
                        with --day-pager (less -R), colors kept, then exit
  --show-ip             Show the IP address in brackets after the name (default: hidden;
                        HIDE_IP=no in the configuration file)
  --show-routine        BigBlueButton: show the routine lines, hidden by default when nothing is
                        wrong with them (network check /bigbluebutton/rtt-check, updates of the
                        learning dashboard); they are counted in the status bar; & key to switch;
                        SHOW_ROUTINE
  -S, --since TIME      Show the lines from TIME: YYYY-MM-DD [HH:MM[:SS]] [Z or +HH:MM],
                        HH:MM[:SS] (today), today, yesterday, @EPOCH, now, or relative (-2h, '-30
                        min', '0.5 day', '3 days ago'). Local time, or UTC with --utc
  --sitemap URL         Odoo sitemap.xml (http or https address; default: SITEMAP of the
                        configuration, otherwise the site of this server found in nginx): the 404
                        pages listed in it are important pages that no longer exist (counted in
                        the health); the other 404 pages never existed (attacks: not counted); the
                        paths refused on purpose by --disable-uri are tagged [disabled] (not
                        counted). Tag before the OS column
  --sitemap-historic SOURCE
                        Sitemap of the pages that existed (http or https address, local XML file,
                        or text file with one URL or path per line; also SITEMAP_HISTORIC): a 404
                        on one of them that is no longer in sitemap.xml is a page removed from the
                        site (to fix, no points, no scan)
  --sitemap-history-file FILE
                        File where every page path ever seen in sitemap.xml is kept (grows only,
                        read at each start): same effect as --sitemap-historic; off = not kept
                        (also SITEMAP_HISTORY_FILE)
  --slow SECONDS        Odoo requests slower than SECONDS (SQL + Python): durations in orange, in
                        red at 3 times the threshold, with the total (default 5; 0: disabled)
  --status-every N      Status bar in reverse video after every N displayed lines: SQL injection
                        attempts, 4xx, 5xx, banned addresses, slow requests since the last
                        detailed report (Ctrl-T or g); 0 = never; default: automatic, two thirds
                        of the terminal height
  --status-header       The date and the host name are not shown at the start of each line: the
                        time stays on each line, and the date and the host name are shown in the
                        status bar instead (date and host of the last line)
  --steps-line          The steps of a test recording (N key) on ONE white reverse-video line,
                        updated at each step (screen only); F key of the menu; STEPS_LINE of the
                        configuration file
  --summary             Also show the session summary at the end of a --no-follow (with Ctrl-C,
                        always shown)
  --suspect             Only the suspicious requests (WordPress, .php, .env, .git, backups,
                        directory traversal…)
  --theme N             Color theme (1.161): 0 = the colors of the terminal (default); 1 = dark
                        background; 2 = light background; 3 = dark background, high contrast; 4 =
                        light background, high contrast. Every color is replaced by the nearest
                        one that reads on that background (python3 apps/_theme.py --demo shows
                        them). THEME in the configuration file; also in /etc/default/app-
                        default.conf for all the programs
  --time-report [MIN]   Every MIN minutes, the same report as Ctrl-T (what changed since the last
                        display) (60 without value)
  --truncate [N]        By default on a terminal: a log line wider than N columns (without N:
                        $COLUMNS - 10) is shortened to « start … last two words » (long URLs);
                        menus and reports are never cut; the daily log keeps the whole lines.
                        TRUNCATE key; --no-truncate: whole lines
  --unack CODE          Remove the check of a finding (it is analysed again as usual); repeatable;
                        then exits
  --underline [N]       One log line out of N underlined on screen, up to 80 percent of the screen
                        width (without N: 10; default: 10; 0 = none); U key of the menu; UNDERLINE
                        of the configuration file
  --uninstall-service   Stop, disable and remove the systemd service app-log-live, then exit; root
  -U, --until TIME      Show only the lines BEFORE TIME (same formats as --since); a date alone
                        includes the whole day. With the live stream, the program stops at that
                        time
  --url-alias PATH=SHORT
                        Show a SHORT path instead of PATH in the URLs (/rooms/abc-
                        def/join=/rooms/R1), whole segments, also inside a longer path; several
                        separated by a comma, repeatable; display only, the logs are unchanged
                        (also URL_ALIAS of the configuration)
  --utc                 Times in UTC: the time of each line, and the times given to --since /
                        --until without a time zone (default: local time)
  -v, --verbose         Show each external command run
  --version             show program's version number and exit
  --visitor-report MIN  1.191: every MIN minutes, the visitors since the last report: different
                        addresses (Odoo accounts, team, robots, anonymous), pages and requests per
                        person; % key: at once; 0 = never (default 60); VISITOR_REPORT
  --warmup-lines        1.199: shows every request of odoo-warmup.py one by one (default: one
                        summary line per warm-up; its errors are always shown)
  --watch [TEXT]        Watches the requests whose URL contains TEXT (comma = several; no value:
                        registration, the event registrations): count, errors, median / 95th
                        percentile / maximum duration, slow requests (--slow) and confirmed
                        registrations, in Ctrl-G, Ctrl-T and the health state; most viewed pages
                        with their visitors and robots, and for /survey/ addresses each survey
                        (title read from PostgreSQL, ticket included) with its accesses and
                        submissions (e.g. --watch journee-portes-ouvertes,/survey/). Does NOT
                        filter the display: to see only those lines, add --only with the same text
```
<!-- AIDE:FIN -->

* **1.162 - Enter key and logged-in users**: while waiting for new lines, **Enter** prints the status bar with the date and time of the action (no legend, counters not reset). The bar counts SSH sessions like the reports (sshd processes and `who` together: it stayed at 0 when `who` gave no origin address) and adds "logged in (who) N (accounts)".
