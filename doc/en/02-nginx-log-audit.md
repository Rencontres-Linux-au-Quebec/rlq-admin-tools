# nginx-log-audit.sh - nginx log report, investigations, bans

Reads the nginx access logs (the site log of `dev`, `lab` or `prod`; default: the detected profile) and produces a numbered report: robots, refusals, attacks, sensitive-file probes, bursts, parallel requests, rotated identities, followed by a proposal to ban offenders. It keeps a reading position, so each run analyses **what is new** (`--history-active` re-reads the active file, `--history-all` the whole history with rotations).

```bash
nginx-log-audit.sh prod                    # report, then offer bans
nginx-log-audit.sh prod --last 24 --no-prompt
nginx-log-audit.sh --investigate 203.0.113.7   # whole-history investigation + RDAP owner of the block
nginx-log-audit.sh --evidence 203.0.113.7      # evidence for/against a ban, read-only
sudo nginx-log-audit.sh --ban 203.0.113.7      # evidence shown, justification and confirmation asked (--yes to skip)
sudo nginx-log-audit.sh --ban 203.0.113.7 --yes --reason ".env scanner"   # justification given in advance
sudo nginx-log-audit.sh --ban-history          # journal of the bans, manual and automatic (fail2ban): date, time, justification, origin
nginx-log-audit.sh --export-bans > bans.txt ; nginx-log-audit.sh --import-bans bans.txt
nginx-log-audit.sh --stats --details       # traffic statistics: codes, IPs, user agents, devices
```

## How a ban is decided

Since 2.102 (night of 2026-12-01), two clues are added: the **sendings** of the password reset and sign-up forms (POST;
`--account-form-posts`, 5 by default: strong sign, +2, like the sensitive files; the display of these pages in GET never counts) and the
**enumeration of the filter combinations** of a listing (`/event?tags=[7,+3]`, `/blog/tag/a,b`; `--facet-sweep`, 60 by default, +1;
5 times this number: strong sign). The score stays out of 7. The fail2ban jails `odoo-account-forms` and `odoo-facet-sweep` go through
this gate; a refused, interrupted or failed automatic ban is written in `gate-refusals.tsv` and shown by `web-monitor.py --alert-history`.

Since 2.203, a **CDN node** is never banned automatically, whatever its score: published range of Cloudflare, or owner of the block (RDAP) or confirmed
reverse name of a CDN. Many visitors share it. The refusal is written in `gate-refusals.tsv`. A person can decide otherwise: `--ban IP --reason TEXT`, then
type BANNIR. Exception: the rented servers of Akamai (Linode), which are not CDN nodes.

Since 2.208, a **sweep by the IP address of the server** counts: the catch-all sensor gives one point, a second one from 3 requests for sensitive files, a
third one from 50 different sensitive files. Such a sweep reaches the threshold, even without any request to the site. An address that uses a wrong name or
asks for an icon stays below.

Since 2.216, a **slow robot** counts: at least 20 refused requests for sensitive files, over at least 6 different hours, give two points, even when it always
asks for the same file. `--investigate IP` also shows its requests to the catch-all sensor: period, addresses asked, codes, User-Agents and requests per hour.

Since 2.204, an address refused less than 10 minutes ago is not investigated again while its requests have not doubled and no SQL injection appeared.
This refusal is recorded too, and the address leaves the jail after 2 minutes instead of 5 seconds (`nginx-hardening.sh` 2.185, run it with `--update`).

Since 2.205, `--unban-check` and `--unban-recommended` have their own lock: a question left without an answer no longer stops the hourly report.

Since 2.189, an injection of ASP.NET code in the URL (`/(X(A))/`, `HttpContext.Current`, `/Windows/WinSxS/`) counts like the sensitive files,
as the shell commands do. A line of the URL list that ends with `[...] (32 different URLs)` stands for several URLs with the same first 100 characters.

Since 2.191, 10 refused SSH attempts on unknown accounts or on `root` are a strong sign, even without a request to the site: the ban is not lifted.
Since 2.202, the temporary ban of the `sshd` jail is not lifted either from 3 such attempts (fail2ban bans before 10).
The investigation shows the attacked port of the server.

Clues are counted per address: sensitive-path probing, page bursts (`--page-burst`: distinct pages in 10 s), parallel dynamic requests in the same second (`--parallel-threshold`, section 11), many robot identities from one address (`--ua-rotation-threshold`). A ban is *suggested* from `--ban-threshold` clues (default 3). Addresses in the white list or in places marked `[protected]` are never proposed. Manual bans are re-evaluated by `--unban-check` (lifting is suggested if no longer justified). When more than 5 IPs are to be lifted, a summary of those IPs is printed after the final tally.

## When and why an address was banned

Every `--ban` and `--unban` records in `~/.local/state/nginx-log-audit/bans.tsv` the date, the time, the **justification** and the origin (account and program: command line, `web-monitor.py`, `app-log-live.py`, report question...). The justification is asked at the keyboard (editable proposal: the evidence); `--reason TEXT` gives it in advance; with `--yes` and no `--reason`, it is recorded as "automatic". To justify an older ban after the fact: `--ban IP --reason "..."` (the ban date does not change).

`--unban IP` lifts **every** ban of the address, with no other command to run: the manual firewall rule, each fail2ban jail that holds it (found by the program) and the CrowdSec list (the address is removed from the ipset and added to `/etc/default/sync-crowdsec-blocklist.allow`, otherwise the next synchronisation would block it again). It first shows what it found, asks for a confirmation and a justification, then records one lift in the journal with the sources lifted. A jail can ban it again if it does the same again. `--unban-check` and `--unban-expired`, which judge the manual ban, lift that one only.

`--investigate IP` starts with the **Bans** section: current state (firewall rule, fail2ban jails with start and end, CrowdSec list) and chronological history (journal of manual bans and `fail2ban.log` with its rotations), then, for each jail involved, its reason and what the address did (refused pages from `blocked-probes.log`, requests to the catch-all sensor...). An address blocked only by fail2ban or by the CrowdSec list does not appear in `--unban-check`, which handles manual bans only.

The **rented server** clue is checked when the reverse DNS names a hosting provider (AWS, OVH, Hetzner...); with `--investigate`, it is also checked when the **owner of the address block** (RDAP) is one, even if the reverse DNS does not show it (example: Vultr behind an unrelated name). The list of **Odoo accounts active** during the requests is searched only when the address asked for a page that needs a session (login, back office, customer account, chat): Odoo does not record the IP address of sessions, and for a robot that only reads public pages this time coincidence would designate members wrongly. Logins found in the Odoo journal for the address itself are always shown.

Refusals produced by our nginx rules are logged to `blocked-probes.log`, not to the site logs; investigations and evidence read it too ("Requests REFUSED by nginx"), otherwise a banned address would look as if it had made no request.

`--unban-recommended` (2.85) runs `--investigate` on EVERY banned address (sub-process: the same code, the same logs including `blocked-probes.log`, the same RDAP, the same verdict engine): the score and the verdict in the table are those of `--investigate`, word for word. An address is lifted only if the verdict is "LEVER LE BANNISSEMENT" (otherwise it stays banned, even with `--yes`). `--unban-check` follows the same logic: it no longer has a verdict of its own (before, it gave 0/7 and "lift" where `--investigate` gave 3/7 and "BANNIR"). An SQL injection in the logs keeps a ban in all three commands. The line `RÉSUMÉ|ip|verdict|reason|bans|score` now carries the score as 6th field. Since 2.87, addresses whose verdict is "BANNIR" (for instance banned only temporarily by fail2ban) get a question "Bannir durablement ... [o/n]" (never automatic: with `--yes` or without a terminal only the `--ban IP` command is printed). The lift and ban questions require o or n (no default answer, Ctrl-C = no). Since 2.88, the logs (fail2ban, catch-all sensor, nginx refusals, site) and the Odoo logins are read ONCE for all the addresses, then the investigations run in parallel (4 at most; variable `NGINX_TOOLS_JOBS=N` to change it). The verdict does not change. Since 2.136, `--unban-check` prepares its investigations the same way (logs read once, investigations in parallel, then the display and the questions one address at a time), the check of the /24 block reads a count made once for all the addresses, its section 6 shows again the investigations it has just made instead of starting them again, and `--investigate` alone keeps only the lines of its address while reading the logs. Since 2.89, the full result of `--investigate` for the address is shown right above each question (lift or ban). Since 2.90, the suspicious URLs that may have caused the ban (nginx refusals, sensitive site pages, catch-all sensor) are listed under the result, to confirm the verdict. Since 2.141, the reason kept by the investigation and the fail2ban traces of the address (detections and bans per jail) are shown with them, a cached result is used only if its full report was kept (otherwise a new investigation runs), and the URLs of an address taken from the cache are found again ([ATTN] when no evidence at all is found). Since 2.91, two clues add to the score: the systematic sweep (at least 30 query variants of one page, for example every combination of the `/event` tags, or 100 distinct URLs repeated under several language prefixes) and the incomplete browser User-Agent (AppleWebKit without "KHTML, like Gecko"). A sweep is never proposed for a lift. The investigation also says whether an Odoo account logged in FROM the address (Odoo journal); the list of accounts active at the same time is shown only when it has 5 accounts or fewer.

Since 2.84, the analysis reports, as information only (no hostility point), 10 or more requests to `/web/reset_password` or `/web/signup`: the logs do not tell a form shown from a form sent, and a robot that follows the links of the login page reads them without submitting anything.

An address blocked **only** by the CrowdSec community list gets the verdict "LAISSER À CROWDSEC" (2.82), with no lift command: the list comes from other servers, and the absence of a local trace does not clear it. `--unban` also removes the CrowdSec list (permanent exception in `sync-crowdsec-blocklist.allow`); the lift recommendation for a manual ban warns about it when CrowdSec blocks too.

## Verdict and recommendation of `--investigate`

`--investigate` ends with **ANALYSIS AND RECOMMENDATION**: it re-reads the investigation as a person would and gives one verdict, its reasons and the command to run.

| Verdict | When |
|---|---|
| DO NOT BAN / LIFT THE BAN | protected address (white list, protected place), verified search engine, logged-in Odoo account, CDN node |
| BAN / KEEP THE BAN | strong sign (sensitive files, mass errors, fake engine, catch-all sensor) or score at the threshold with a sign of hostility; the duration by origin is given |
| LEAVE IT TO FAIL2BAN | strong sign, but score under the threshold: a firewall ban would need an exception |
| REFUSE THE ROBOT BY ITS NAME | no sign of hostility, but the robot gives its name in its User-Agent ("CareerScout/1.0", "webzio (+https://...)") and `bot_blocker.conf` does not refuse it: refusing it by name follows the robot when it changes address |
| LIFT THE BAN | banned address with no sign of hostility: fail2ban catches a new burst on its own |
| NO ACTION | nothing to report |

Notes are added: name already refused in `bot_blocker.conf`, probable nature of the requests (job offers, RSS feeds, forms), **type of address** (VPN, Tor exit, relay, hosting provider, from the block owner and the official list of Tor exits, cached one day), access provider address, current fail2ban and CrowdSec bans. The country is not a criterion: it is the server's, not the person's. When the RDAP organisation says nothing ("Admin"), the network name is shown instead.

Several addresses at once: `nginx-log-audit.sh --investigate 203.0.113.7 198.51.100.4` (or `203.0.113.7,198.51.100.4`). Each address is investigated in turn, then a **summary** gives the verdict of each and the commands to run (`--ban`, `--unban`), which check again and ask for confirmation.

## Reviewing manual bans every day (`--unban-check`)

In a terminal, the end of `--unban-check` offers to investigate all the suspect addresses of section 3, then to ban those with the verdict BAN, one question per owner of the addresses: all, none, or one by one (2.198).

`--unban-check` (run as root) re-evaluates each manual ban with the current rules and proposes lifting the unjustified ones. Its verdicts:

- **justified**: at least one strong sign (sensitive files, errors in bulk, fake search engine, catch-all sensor) or repeated refusals in `blocked-probes.log`: keep it;
- **to check**: a single burst of pages and no strong sign: a browser or a monitoring tool can do that. Nothing is lifted by this verdict; read the requests and decide;
- **inconsistent**: the address changed during the investigation: no verdict, run `--investigate` again;
- **without trace**: no request left in the logs: the ban history (fail2ban jails, ban log) is shown.

After the list, the section **AUTRES POINTS A RE-VERIFIER** runs read-only checks and prints the command for each: team addresses among the bans, fail2ban jails, addresses refused by nginx that also received normal pages (possible false positive), logs used by the checks, and the commands to run by hand for each address to check. Since 2.139, the check of refused addresses ignores the refusals of `/robots.txt` and of the standard discovery files (`/.well-known/gpc.json`, `/ads.txt`, `/llms.txt`...) still in the kept `blocked-probes.log`, as `--investigate` does. Its sections 1 to 5 can be copied as they are for a review.

Section **6** (2.80): the program itself runs `--investigate` for each address of section 5 (20 at most, variable `UNBAN_CHECK_INVESTIGATIONS`) and shows only its block **ANALYSIS AND RECOMMENDATION** (verdict, reasons, command), then a summary and the `--ban` or `--unban` commands to run. The full report of an address: the command of section 5.

To run it every morning, as root:

```
0 7 * * * root /opt/rlq-admin-tools/nginx-log-audit.sh prod --unban-check --no-prompt
```

## Duration of bans (expiry)

A firewall ban is no longer permanent: an address changes hands over time (a cloud instance goes to another customer, a subscriber line to another subscriber). Its duration depends on the **origin** of the address, decided when banning:

| Origin | Recognized by | Key (option) | Default |
|---|---|---|---|
| VPN, Tor, relay (checked first) | owner of the block (RDAP) or official list of the Tor exits | `BAN_DAYS_VPN` (`--ban-days-vpn`) | 7 days |
| hosting provider, cloud | reverse DNS (AWS, OVH, Vultr...) or owner of the block (RDAP) | `BAN_DAYS_HOSTING` (`--ban-days-hosting`) | 30 days |
| access provider | reverse DNS of a subscriber line (dsl, cable, pool, dyn..., or the address written in the name) | `BAN_DAYS_ISP` (`--ban-days-isp`) | 90 days |
| unknown | neither | `BAN_DAYS_OTHER` (`--ban-days-other`) | 365 days |

`0` = no expiry. `--ban IP --ban-days N` sets the duration of that ban only, whatever the origin. On a terminal, without `--ban-days` or `--yes`, `--ban IP` asks for the number of days after the confirmation and proposes the default of the origin (Enter accepts it). The expiry date and the origin are written in `bans.tsv` (columns 6 and 7) and shown by `--investigate` and `--ban-history`.

`--unban-expired` (root) shows each manual ban with its date, its expiry date and the decision, then asks once (`--yes`: no question) and lifts those whose expiry date has passed, through `--unban` (journal and persistent rules updated). A ban recorded before version 2.73 gets an expiry date computed from its ban date, written once in the journal. A rule absent from the journal (set by hand) has no known date: it stays in place; `--ban IP --reason TEXT` sets its expiry from today.

`--ban` and `--unban-expired` write `/etc/cron.d/nginx-log-audit-expiry`, which runs `--unban-expired --yes` every day at 4:23 (log: `/var/log/nginx-log-audit-expiry.log`).

**Speed (2.196).** `--investigate`, `--ban`, `--unban-check` and `--unban-recommended` read each log once, several files at the same time, with `apps/nginx-log-scan` (Rust, static executable for x86_64, nothing to install). It only extracts lines and counts: the score and the verdict stay in `nginx-log-audit.sh`. On another processor, or if it fails, `awk` reads the logs: slower, same result. `NGINX_TOOLS_JOBS=N`: files read at the same time (default: the number of processors, 4 at most). `NGINX_TOOLS_LOG_SCAN=off`: always `awk`. Rebuild after a change of the sources: `apps/nginx-log-scan/build.sh` (needs `cargo` and `gcc`).

### Ban shared between servers

`--ban IP --yes --shared-evidence SERVER:N/7 [--ban-until DATE]` applies here a ban decided on another server (used by `pve-ban-sync.py`). No investigation is made, because the logs of this server do not know the address. The white list, the CDNs, the threshold and the expiry are checked here; a refusal is written in `gate-refusals.tsv`. `--unban-check` and `--unban-recommended` leave these bans out: they are lifted by their expiry, by their server of origin or by `--unban`.

## Options
<!-- AIDE:DEBUT -->
```text
Usage: nginx-log-audit.sh [dev|lab|prod] [OPTION]...
nginx log report: robots, refusals, attacks, investigations of suspicious IPs, bans.

Arguments :
  dev | lab | prod             environment (site log); default: that of the detected profile

Options (in alphabetical order):
  --account-form-posts N       sendings of the account forms (password reset, sign-up) from one address from which the clue is a strong sign (default: 5)
  --anonymize                  anonymizes what is displayed (IP addresses, emails, identifiers, tokens) with stable pseudonyms; key ANONYMIZE
  --app NAME                   application behind nginx (profile apps/NAME.conf: odoo, bbb…); detected by default
  --ban IP                     ban IP at the firewall (evidence shown, justification and confirmation asked)
  --ban-days N                 with --ban: duration of THIS ban in days, whatever the origin (0: no expiry)
  --ban-days-hosting N         length of a ban of a hosting or cloud address, in days (default: 30; 0: no expiry)
  --ban-days-isp N             duration of a ban of an access provider address, in days (default: 90; 0: no expiry)
  --ban-days-other N           duration of a ban of an address of unknown origin, in days (default: 365; 0: no expiry)
  --ban-days-vpn N             duration of a ban of a VPN, Tor or relay exit, in days (default: 7; 0: no expiry)
  --ban-history                journal of the bans and lifts, manual and automatic (fail2ban): date, time, justification, origin (read-only)
  --ban-sqli                   ban the addresses that sent an SQL injection in the access log (list and confirmation asked, unless --yes)
  --ban-threshold N            number of clues from which a ban is suggested (default: 3)
  --ban-until DATE             with --shared-evidence: exact expiry of the ban (YYYY-MM-DD HH:MM)
  --bloc-env-min N             nombre d'adresses du même bloc /24 qui demandent des fichiers .env à partir duquel le bloc est jugé hostile (défaut : 3)
  --bot-exempt IP              exempt IP from the refusal by User-Agent ONLY (bot_blocker.conf) for --bot-exempt-days days: a verified person (confirmation, unless --yes)
  --bot-exempt-days N          duration of an exemption in days (default: 30; 0: no end); key BOT_EXEMPT_DAYS
  --cache-hours N              with --unban-check and --unban-recommended: reuse the table result less than N hours old, from this machine and environment, except a lift and a result without full report (default: 24; 0: never)
  --changelog                  show the change log
  --compare [FILE]             compare the last 24 hours with the 24 hours before (codes, blocks, IP, paths) and writes the report to FILE (mode 600); read-only
  -c, --config FILE            configuration file to read ALONE (otherwise: /etc/default/nginx-log-audit.conf, then ~/.nginx-log-audit.conf;
                               keys: APP, BAN_THRESHOLD, BLOC_ENV_MIN, LANGUAGE, NO_PROMPT, PAGE_BURST, PARALLEL_THRESHOLD, SCRIPT_SWEEP, THEME, UA_ROTATION_THRESHOLD, VERBOSE)
  --config-merge               rewrite the configuration file from the NEW default configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then exit
  --details                    with --stats: detail of each indicator
  --evidence IP                evidence for or against banning an IP and verdict, asking and banning nothing (read-only)
  --export-bans [FILE]         export the manual bans (standard output by default)
  --facet-sweep N              combinations of the filters of a listing (/event?tags=[..], /blog/tag/a,b) from one address from which the clue is retained (default: 60)
  --fail2ban                   state of the jails and fail2ban ban history
  --format                     table format for --table: text (default) or csv
  -h, --help                   show this help and exit
  --import-bans FILE|-         import bans (- : standard input); preview, then confirmation
  --history-active                       analyse the whole active file (not only what is new since the last run)
  --history-all                   analyse the whole history, rotations included
  --investigate IP [IP...]     full investigation (whole history, block owner, VPN or Tor), then verdict and recommendation; several IPs: summary
                               and the active Odoo accounts during its requests (PostgreSQL database, read-only)
  --ip ADDRESS                 limit the report to one address
  --lang LANG                  display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --last HOURS                 limit all sections to the last HOURS hours
  --menu                       interactive menu of the common operations (dialog if installed; terminal required)
  --min-score                  with --table: only the addresses whose score is at least N
  --no-lookup                  with --ban-sqli: no DNS or RDAP query (owner, country); only the logs are read
  --no-prompt                  do not offer to ban at the end of the report
  --no-verify-bots             the report does not check the robots refused with 403 (section [1 bis]); key VERIFY_BOTS=no
  --page-burst N               distinct pages in 10 s from which the « burst » clue is retained
  --parallel-threshold N        dynamic requests from one IP within the same second from which section [11] reports them (default: 5)
  --reason TEXT                with --ban or --unban: justification recorded in the ban journal
  --refresh                    with --unban-check and --unban-recommended: run all the investigations again, without the table
  --repair-bans                check that each ban really blocks (order of the ufw rules, bans of fail2ban without a firewall rule) and repair after confirmation (--yes: no question); exit code 3 when something is left to repair
  --report-err                 print at the end an error report to copy and paste (program, version, server,
  --reverse                    with --table: reverse the sort order
                               failures, warnings); disables colours and interactive questions
  --script-sweep N             distinct script files (.php, .asp, .jsp, .cgi) not served from which the « script sweep » clue is retained (default: 10)
  --shared-evidence SRV:N/7    with --ban and --yes: evidence established on another server (pve-ban-sync.py); white list and CDN checked here
  --sort                       with --table: sort by score, date, ip or verdict (default: score)
  --stats                      traffic statistics (codes, IPs, User-Agents, visitors' devices)
  --table                      table of the results per IP address (SQLite table: no investigation, no log read)
  --theme N                    color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (THEME in the configuration)
  --ua-rotation-threshold N    different robot identities for the « double identity » clue
  --unban IP                   lift EVERY ban of IP: firewall, fail2ban jails, CrowdSec list (justification asked)
  --unban-cdn                  lift the bans of Cloudflare addresses (preview, then confirmation)
  --unban-check                re-evaluate each manual ban (lifting suggested if unjustified)
  --unban-expired              lift the manual bans whose expiry date has passed (preview, then confirmation; run every day by cron)
  --unban-recommended          list banned IPs that --investigate recommends lifting (same verdict as --investigate), and offer to unban them (old name: --unban-low-score)
  -v, --verbose                show every command run
  --verdict                    with --table: only the addresses with this verdict (e.g. BANNIR)
  --verify-bots                are the addresses refused with 403 by the User-Agent rule really robots? (team, Odoo account, normal
                               browsing, verified DNS name of the search engines); exemption offered for a person; whole active log, or --last HOURS
  --version                    show the version and exit
  --yes                        with --ban or --unban: without asking (justification: --reason, otherwise automatic)
```
<!-- AIDE:FIN -->

`--theme N` (2.86) chooses a color theme (0 = terminal colors, 1 dark background, 2 light background, 3 and 4: high contrast); `THEME` in the configuration; see `00-overview.md`.
