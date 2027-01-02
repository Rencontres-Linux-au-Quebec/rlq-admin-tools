# Overview and concepts

*nginx-tools* is a suite of command-line programs to install, audit, monitor and maintain an **nginx + Odoo** server (and, with the same engine, a **BigBlueButton** server). It is written for system administrators who know Linux (systemd, nginx, PostgreSQL, firewalls) and Odoo (Community 18, ERPLibre-style installs).

## The programs

| Program | Language | What it does | Needs root |
|---|---|---|---|
| `nginx-hardening.sh` | bash | 16-step audit/installation of the server: nginx, firewall, Odoo limits, fail2ban, HSTS, log retention, e-mail relay | `--update` only |
| `nginx-log-audit.sh` | bash | nginx log report: robots, refusals, attacks, IP investigation, bans | for bans |
| `sync-crowdsec-blocklist.sh` | bash | imports the CrowdSec community blocklist into two firewall ipsets | yes |
| `web-monitor.py` | python | orchestrator: hourly pass, alerts, summaries, one-question-per-fix `--apply` | for fixes |
| `app-health-check.py` | python | health check of nginx + the application (probes, TLS, sensitive files, e-mail DNS) | partly |
| `app-log-check.py` | python | analysis of Odoo's systemd journal (protocol attacks, tracebacks, noise) | partly |
| `app-log-live.py` | python | real-time Odoo log with visitor names, country, bans and a dashboard | partly |
| `odoo-backup.sh` | bash | native-format Odoo backup/restore with retention, remote copy and systemd timer | yes |
| `odoo-update-module.sh` | bash | updates Odoo modules (`rlq_*` by default) with the service stopped, then restarts and warms up | yes |
| `odoo-warmup.py` | python | warms Odoo's caches after a restart | no |
| `odoo-mail-retry.py` | python | lists and resends Odoo e-mails in *exception* state | yes |
| `odoo-chat-post.py` | python | creates Discuss alert channels/threads, a restricted bot account, and posts alerts | no |
| `odoo-docs.py` | python | publishes this documentation into Odoo (OCA `document_page` wiki or website pages) | no |
| `zip-versions.py` | python | reports versions inside release archives, compares with the installation | no |
| `convert-img.sh` | bash | converts images (`.heic`, `.jpg`, `.png`, `.webp`, `.avif`, `.jxl`, `.tiff`, `.gif`, `.bmp`, RAW) to JPEG, PNG, WebP, HEIC, AVIF, JPEG XL or TIFF, changes their size or renames them after their date | no |
| `host-perf-audit.py` | python | on a Proxmox host (or any Linux server): what limits the performance - CPU, memory, disks, ZFS, network, guests - and whether SSD disks are justified | for a full report |
| `pve-ban-sync.py` | python | on a Proxmox host: the addresses banned on one server are banned on the others too, with their expiry (report only by default) | yes |
| `pve-config-sync.py` | python | on a Proxmox host: the common files of /etc/default installed in every container and VM where they are missing, merged where they exist | yes |
| `pve-dashboard.py` | python | on a Proxmox host: live dashboard of the host and of every container and VM, refreshed every minute (read-only) | yes |
| `pve-nightly-update.py` | python | on a Proxmox host: updates the containers and VMs at night, one after the other, and checks that every service is back (report only without `--apply`) | yes |
| `glances-events.py` | python | on a Proxmox host (or any Linux server): keeps the events of Glances on disk (disk waits, memory, processor...) and reports them | yes |
| `honeypot-sensor.py` | python | on an isolated honeypot VM: writes who connects to the trap ports; report and list of the addresses, bans nobody | for the service and the report |
| `pve-watch.py` | python | on a Proxmox host: overview of the host and every guest, problems worst first, alerts when something is new, metrics for Grafana | yes |
| `pve-security-audit.py` | python | on a Proxmox host: security and update audit of the host, the running containers and the running VMs, with a verdict per machine (update recommended or systems up to date) | yes |
| `system-hardening.sh` | bash | operating system hardening (Proxmox host, VM, LXC container): security updates (unattended-upgrades), audit (auditd), file integrity (AIDE), daily summary by e-mail | `--update` only |
| `admin-menu.sh` | bash | single menu for the administration programs (those with `--menu`), graphical with dialog or text | no (the programs it starts ask for their own rights) |
| `collect-all-advise.sh` | bash | daily report: gathers the reports and logs of the Odoo, BigBlueButton and YunoHost guests, anonymised | root |
| `collect-daily-to-send.sh` | bash | one .tar file to send every day for the analysis of the servers, with the changes since the day before | root |
| `nginx-link-page.sh` | bash | public link pages on the Odoo site, built from one configuration file, with statistics and access groups | root for `--update` and passwords |
| `odoo-sql-maint.sh` | bash | maintenance SQL queries for an Odoo database (push keys, orphan tables, Odoo backups, XSS traces) | PostgreSQL account; `--yes` for destructive queries on production |
| `yunohost-check.sh` | bash | functional tests of the YunoHost applications, internal or external, with reference and comparison | root in internal mode |
| `attack-daily-report.py` | python | daily attack report, from the firewall down to the application, with recommendations (`--advise`) | partly; root to read everything |
| `db-anonymize.py` | python | anonymized copy of an Odoo database (names, e-mails, phone numbers of all the contacts), tested and ready to import on DEV | root; readable archive (`--input`): no root |
| `linux-scores.py` | python | daily health score of the Linux servers | partly |
| `sqli-investigate.py` | python | investigation of the SQL injection attempts (read-only) | partly |
| `rlq.sh` | bash | everyday commands of the suite: installation, update (`--fetch`), configuration merge, programs that apply | `--install`: root; `--fetch`: write access to the folder of the suite |
| `rlq-role-run.sh` | bash | the only program the sudo roles may run as root, with actions of fixed options (ban, lift, investigate, harden) | run through sudo by role |

Shared components live in `apps/` (profile detection, report generator, i18n, anonymizer, RDAP/whois, IP cache, mail...). They are internal: do not run them directly except `apps/_anonymiser.py` (a filter).

## Folders `CHANGELOG.md` and `doc/`

* **`CHANGELOG.md`** (repository root) - the change log of every program: one section per program (`## NAME`), most recent version first. `--changelog` shows only the section of the program that is run. Earlier history is archived outside the repository.
* **`doc/`** - everything else, in one folder with a sub-folder per language: `doc/en/` and `doc/fr/` hold the administrator manual (Markdown, same file names in both languages), `build_docs.py` (which inserts each program's real `--help` and builds the GitHub pages and the Odoo website module `rlq_tools_docs`), and the configuration templates `NAME.conf.example` (identical in `en/` and `fr/`, kept in sync; the English copy is the one read on first run). `doc/` also holds the maintainers' notes (`CONTEXTE.md`, `DROITS.md`, e-mail and BigBlueButton notes) and `nginx-tools.version`. No program needs the manual on a server.

## Requirements

* Debian/Ubuntu-like system with systemd. BigBlueButton 2.7 on Ubuntu 20.04 means **Python 3.8** - the code avoids newer syntax.
* `python3`, `bash`, `gawk` or `mawk`; recommended: `geoip-bin` + `geoip-database` (local country lookup), `fail2ban`, `ufw` or `iptables`/`ipset`, `curl`.
* PostgreSQL access is read-only through `runuser -u postgres -- psql` (this is why anything touching Odoo's database needs root).
* Missing software (rule of 2026-12-09, `apps/_requis.py`): at startup every program checks the tools it uses (`curl`, `openssl`, `dig`, `host`, `whois`, `qrencode`, `rsync`, `xz`, `geoiplookup`...). As root in a terminal, ONE question installs them all (`apt-get install -y`; `dnf`, `zypper` or `pacman` for the packages known in `apps/_requis-packages.tsv`); a refusal is remembered 30 days. Without a terminal (cron) or without root: one line with the command, at most once a day. `NGINX_TOOLS_INSTALL=no`: no check. The program always goes on.

### Other distributions (Fedora, RHEL, openSUSE, Arch)

The administration programs start there and find the package manager (`dnf`, `zypper`, `pacman`). What differs:

| Program | Outside Debian and Ubuntu |
|---|---|
| `system-hardening.sh` | `--update` on Fedora 42 and later, RHEL and derivatives 9 and later too; check only on openSUSE and Arch |
| `nginx-hardening.sh` | Packages and owner of the logs of the distribution; ports of Odoo closed in `firewalld` when it is active. Otherwise, the iptables rules do not survive a reboot |
| `nginx-log-audit.sh` | Manual bans put back at boot by `rlq-bans.service` (nftables) |
| `sync-crowdsec-blocklist.sh` | Rules put back at boot by the cron (`--install-cron`); `cronie` is installed when missing |
| `pve-config-sync.py` | Runs on the Proxmox host; the guests can be another distribution |

RHEL, Rocky and AlmaLinux: enable EPEL (`fail2ban`, `lynis`, `glances`...).


## Installation

To set up a new server, or to check one (`rlq.sh --first-setup` for any Linux, with the steps of BigBlueButton, Odoo, Proxmox and YunoHost, from the git clone to the timers), see [New server, or check of a server](40-first-setup.md).
To upgrade BigBlueButton (before and after `bbb-install.sh`), see [Upgrading BigBlueButton](39-bbb-upgrade.md).

The programs are installed and updated with **Git**. The full procedure, the first installation, the update and first steps with Git are in [Installation and updates with Git](32-installation-git.md).

```bash
sudo git clone https://github.com/Rencontres-Linux-au-Quebec/rlq-admin-tools.git /opt/rlq-admin-tools
sudo /opt/rlq-admin-tools/rlq.sh --install                     # PATH and aliases for every user (root, once)
/opt/rlq-admin-tools/nginx-hardening.sh --check              # audit, changes nothing
sudo /opt/rlq-admin-tools/nginx-hardening.sh --update        # install/repair what is missing (backs up modified files)
sudo /opt/rlq-admin-tools/rlq.sh --fetch                       # update, later
sudo /opt/rlq-admin-tools/rlq.sh --config-merge          # after an update: merge the configuration of every program
```

The programs and the tests come from the same repository: they are always at the same version.

## Conventions shared by every program

**First line.** Every run prints `NAME vVERSION` first (even `--help`). Data-producing or streaming programs print it on standard error.

**Versions.** `MAJOR.MINOR.YYYYMMDD.HHMMSS` (local time). `--version` prints it; `--changelog` shows the section `## NAME` of `CHANGELOG.md`, newest first, with version numbers colored on a terminal only.

**Configuration layering.** Like the usual Linux programs, from the most general to the most precise: the last source that sets a value wins (see [Reading order of the configuration](#reading-order-of-the-configuration)). The personal file always ends with `.conf`: an old personal file with the `.cfg` extension (previous rule) is renamed to `.conf` automatically at the next run, with a notice; if both exist, the `.conf` is read and the old one is reported, never merged nor deleted. `-c/--config FILE` reads that file **alone** and it must exist. Files are *parsed, never executed*; only known keys are kept. At start-up each program prints which files it read, with their modification date and a one-line summary of the important options. A default file is created on first run from `doc/NAME.conf.example`. A file in which **no option is active** (everything still in comments: never changed) is rewritten from the current template at the next run when the template changed (new keys, new comments); a file with at least one active `KEY=value` line is never touched (`NGINX_TOOLS_CONFIG_MAJ_AUTO=0`: never rewrite). Shared keys (`ANONYMIZE`, `LOG_KEEP_DAYS`, language...) live in `/etc/default/app-default.conf`.

**Checked values.** Every configuration value is checked by its name at start: an existing PostgreSQL database for `*DB`, a whole number for `*_DAYS`, `*_MAX`, `*_TIMEOUT`..., a port from 1 to 65535, an existing file or folder, an `http://` or `https://` address, an e-mail address. A wrong value is reported with its reason; the program goes on with its default values.

**Important messages in red.** Errors and configuration warnings are shown in bold red on a terminal (not in redirected output, except with `--color always`, and not when `NO_COLOR` is set).

**Language.** Programs speak English and French (other languages: add `lang/NAME.XX.po`, see *Translation*). Priority: `--lang` > `NGINX_TOOLS_LANG` > the program's variable (`WEB_MONITOR_LANG`...) > `LANG=` or `LANGUAGE=` in the configuration files (the last one read wins) > the environment as gettext: GNU `LANGUAGE` (`fr_CA:fr:en`, ignored under the `C` locale), then `LC_ALL`, `LC_MESSAGES`, `LANG` - the first defined wins, so a forgotten `LC_ALL` hides `LANG`. The *Options* line at start-up says which setting decided: `--lang en (LC_ALL=C.UTF-8 ; LANG=fr_CA.UTF-8 ignored)`.

**Color themes (`--theme N`).** `0` = the colors of the terminal (default, nothing changes); `1` = dark background; `2` = light background; `3` = dark background, high contrast; `4` = light background, high contrast. Every color a program writes is replaced by the nearest one of the 256-color palette whose contrast with the background of the theme reaches the minimum (WCAG ratio 4.5 for the themes 1 and 2, 7 for 3 and 4); a reverse video becomes an explicit text and background; "faint" text becomes a gray that reads. The reference backgrounds are the worst plausible ones (#262626 and #eeeeee): a pure black or white background reads even better. Order of choice: `--theme`, `THEME` of the program's file, `THEME` of `app-default.conf` (one value for all the programs), `NGINX_TOOLS_THEME` (exported to the programs started), 0. Programs wired: app-log-live.py, web-monitor.py, nginx-log-audit.sh. Preview of each theme on its reference background: `python3 apps/_theme.py --demo [N]`. A test (`test_theme.py`) checks the contrast of EVERY color these programs write, for each theme.

**Alphabetical options.** Help lists options alphabetically; a test enforces it.

**`--report-err`.** Prints at the end a paste-ready report: program, version, command, host, system, duration, exit code, versions of the whole suite, failures, warnings, recommendations. Secrets are masked; colors and prompts are disabled. This is the preferred way to report a problem.

**Read-only by default.** Programs that change the system say so, ask for confirmation, and back up files they modify. `--yes` removes questions where it makes sense.

**`--verbose`** is forwarded to every program a program launches, so every external command is visible.

**Progress.** Long programs print one line per step with elapsed time on standard error, only on a terminal or with `--verbose` (never in pipes or cron).

**Privilege notice.** A reader program run without root prints "Limited rights (not root): ..." stating what will be incomplete (silence with `NGINX_TOOLS_AVIS_ROOT=0`). See *Who must be root*.

## Reading order of the configuration

Every program reads its settings in this order. The **last** source that sets a value wins.

| Order | Source | Scope |
|---|---|---|
| 1 | environment variables (`LC_ALL`, `LC_MESSAGES`, `LANG` for the language) | session |
| 2 | `/etc/default/app-default.conf` | every program, every user |
| 3 | `/etc/default/NAME.conf` | one program, every user |
| 4 | `~/.app-default.conf` | every program, one user |
| 5 | `~/.NAME.conf` | one program, one user |
| 6 | command line (`--lang=fr`) | this run |

Example: the server has `LANG=en_US.UTF-8` and `/etc/default/app-default.conf` contains `LANG=fr`. The programs are shown in French; `--lang=en` gives English for one run.

- In the files, `LANG=fr`, `LANG=fr_CA.UTF-8` and `LANGUAGE=fr` are the same setting. `auto` follows the environment.
- The common files give only the common settings: `ANONYMIZE`, `COLOR`, `DEBUG_LEVEL`, `LANG` / `LANGUAGE`, `LOG_KEEP_DAYS`, `THEME`, `VERBOSE`.
- `-c FILE` replaces the four files by that one alone.
- The start line "Options: --lang fr (LANG=fr ...)" says where the language comes from.
- `NGINX_TOOLS_LANG` and `NAME_OF_THE_PROGRAM_LANG` are not settings of the system: a program of the suite uses them to give its language to those it starts. They are worth `--lang`.

## Common options

Every administration program has these eleven options, with the same meaning everywhere. A test of the suite (`test_conventions`, `OptionsCommunes`) checks that each program lists them in its `--help`.

| Option | Effect | Configuration key |
|---|---|---|
| `--changelog` | Shows the section of the program in `CHANGELOG.md`, newest version first; version numbers in color (rule of `--color`) | none |
| `--color WHEN` | Colors: `auto` on a terminal only (default), `always` also in a pipe or a file, `never` none | `COLOR` |
| `-c, --config FILE` | Reads this configuration file ALONE (instead of `/etc/default/NAME.conf` and `~/.NAME.conf`) | none |
| `--config-merge` | Rewrites the configuration file from the new template, keeping the values set (copy `FILE.bak-YYYYMMDD-HHMMSS` first, in `/etc/default/old-cfg` for a file of `/etc/default`), then exits. For every program at once: `rlq.sh --config-merge` | none |
| `-h, --help` | Shows the help: options in alphabetical order, in color on a terminal | none |
| `--lang LANG` | Language of the messages: `fr` or `en` | `LANGUAGE` |
| `--menu` | Interactive menu of the common operations of the program (`dialog` if installed, text otherwise; terminal required) | none |
| `--report-err` | At the end, prints an error report to copy and paste (program, version, host, failures, warnings) | none |
| `--theme N` | Color theme: `0` colors of the terminal (default), `1` dark background, `2` light background, `3` and `4` high contrast | `THEME` |
| `-v, --verbose` | Shows each external command run (and each web request for the Python programs) on the error output | `VERBOSE` (where the program reads it) |
| `--version` | Shows the name and the version of the program | none |

`COLOR`, `LANGUAGE`, `THEME` and `VERBOSE` can also be set once for every program in `/etc/default/app-default.conf`; the reading order above applies. Other options found in many programs keep a meaning of their own: `--anonymize` (only where the output holds addresses, e-mails or identifiers), `--yes`, `--dry-run`, `--install-timer`. The test runner `nginx-tools-tests/run-all.sh` is not an administration program and has only some of these options.

### Colors in a pipe

By default a program writes its colors on a terminal only: `PROGRAM | less` has none. Two ways to keep them:

```bash
glances-events.py --color always | less -R      # this time only
```

or, once and for all, `COLOR=always` in `/etc/default/app-default.conf` (every program) or in the file of one program. `less -R` is needed: without `-R`, `less` shows the codes (`ESC[1;31m`) instead of the colors.

The first rule that applies wins:

1. `--color always` or `--color never` on the command line.
2. `NO_COLOR` set, or `TERM=dumb`: no color.
3. `COLOR=never`: no color. `COLOR=always`: colors on a terminal, and in a pipe started from a terminal.
4. Otherwise (`auto`): colors on a terminal only.

`COLOR=always` never writes codes in a file (`> report.txt`), in cron, in a service, in an e-mail, nor in an output that another program of the repository reads. Beware of `PROGRAM | tee file` or `PROGRAM | grep ...` started from a terminal: it is a pipe, the codes are there; add `--color never`.

## Anonymized output (`--anonymize`)

Every program accepts `--anonymize` (or `ANONYMIZE=1`, `NGINX_TOOLS_ANONYMIZE=1`). IP addresses become `IP-4f2a9c`, e-mails `usager-9c1e03@anonyme.invalid`, logins/user names `ID-3b7d11`, tokens/passwords/cookies `***`. Pseudonyms are **stable** (HMAC-SHA256 with a per-machine secret salt stored in `/etc/default/nginx-tools-anon.salt` or `~/.nginx-tools-anon.salt`, mode 600), so the same visitor keeps the same pseudonym from one report to the next, which makes shared excerpts safe to post. Loopback, masks and version numbers are left alone. The filter *fails closed*: if it is requested but missing, the program stops instead of printing clear data. `apps/_anonymiser.py --pseudonyme VALUE` tells you which pseudonym a known value maps to. Limit: only the recognized patterns are masked (a person's name written in free text is not).

## Lists of trusted addresses

Addresses specific to an installation live **outside the code**, in `/etc/default`:

* `nginx-tools-white-list.conf` - trusted addresses: never banned, allowed to development/lab sites.
* `nginx-tools-ip-location.conf` - named places (`# University [shared] [protected]`), no access granted.

`nginx-hardening.sh --update` generates the nginx snippets from these files (`team-ips-geo.conf`, `team-ips-allow.conf`); never edit those by hand.

## Data kept by the suite

* `/var/lib/nginx-tools/ip-cache.sqlite` (mode 600): DNS name (30 days), block owner and country (90 days); failed lookups are never cached; addresses unseen for 180 days are purged (an IP address is personal data). `--no-cache`, `NGINX_TOOLS_IP_CACHE=off|path`.
* Program logs (`app-log-live`, `web-monitor`, `odoo-update-module`) are kept `LOG_KEEP_DAYS` days (180 by default, 0 = forever).
