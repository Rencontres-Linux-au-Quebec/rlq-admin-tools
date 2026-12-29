# pve-ban-sync.py - bans shared between the servers of a Proxmox host

Run it **on the Proxmox host**, as root. An address banned on one server is banned on the other LXC containers and VMs too, with the same expiry.

At each run it reads, in every running guest, the journal of the bans of `nginx-log-audit.sh` and the white list. A ban in force whose score reached 3/7 on its server of origin is sent to the servers that do not have it. `nginx-log-audit.sh` applies it there, with the firewall of that server (iptables, ufw or the one of YunoHost).

**By default it is a report: nothing is written**, in the guests or on the host.

```bash
pve-ban-sync.py                    # what would be banned or lifted, server by server
pve-ban-sync.py --install-timer    # the same report every 15 minutes (journalctl -u pve-ban-sync.service)
pve-ban-sync.py --apply            # shows the changes, then asks for a confirmation
pve-ban-sync.py --list             # the shared list
pve-ban-sync.py --history          # bans and lifts sent, refusals
```

Fill in the white list of every server first (`pve-config-sync.py --files nginx-tools-white-list.conf`). With `APPLY=yes` in `/etc/default/pve-ban-sync.conf`, the timer bans without a question: at most 20 addresses per run (`MAX_BANS`), the highest scores first. The guests need `nginx-log-audit.sh` 2.201 or later; an older one shares its bans but receives none.

**Never shared**: an address of the white list, or of a protected place, of **any** server or of the host; a CDN address (Cloudflare, Akamai, Fastly, Imperva, BunnyCDN); a ban below 3/7, without a known score, or made as an exception. The server that receives the address checks it again. Refusals (`/var/lib/pve-ban-sync/refusals.tsv`) and decisions (`history.tsv`) are written **before** the first ban. When these files cannot be written, or when the white list of a running server cannot be read, no ban is sent.

**Webmasters protected on every server**: only the server of the Odoo site knows that an address is the one of a signed-in webmaster. With `TEAM_FROM=105` (number of the guest of the site in service) in the configuration file, the addresses of its signed-in internal users are sent at each run to the other guests, whose `nginx-log-audit.sh` (2.211 or later) then never bans them, even without `APPLY=yes`. No name is sent: only the address and its expiry, 14 days after the last activity (`TEAM_DAYS`), in `/var/lib/nginx-tools/team-addresses.tsv`. It is not the white list: no access is given. An address of the team that is already banned is reported, never lifted automatically. The `sshd` jail of fail2ban reads the white list only. `--check` shows the number of addresses and writes nothing.

| Lift | Effect |
|---|---|
| by hand, on any server (`nginx-log-audit.sh --unban IP`) | lifted everywhere; the address comes back only if a server bans it again |
| by a review of the server of origin | the copies are lifted |
| by a review of another server | kept for that server only |
| at the expiry | each server lifts the ban by itself |

A stopped or unreadable server never causes a lift.

**Limits**: the program reads the journal, not the firewall, so a rule removed by hand with `iptables` or `ufw` is not seen as a lift. A compromised server could have addresses banned or lifted on the others: the white list and `MAX_BANS` limit this, and `EXCLUDE` takes a server out. A ban without expiry is applied elsewhere with the usual duration of that server.

Configuration: `/etc/default/pve-ban-sync.conf` then `~/.pve-ban-sync.conf`. Important keys: `APPLY`, `MAX_BANS`, `MIN_SCORE`, `GUESTS`, `EXCLUDE`, `TEAM_FROM`.

<!-- AIDE:DEBUT -->
```text
usage: pve-ban-sync.py [--anonymize] [--apply] [--changelog] [--check] [-c FILE] [--config-merge]
                       [--exclude IDS] [--guests IDS] [-h] [--history [DAYS]] [--install-timer]
                       [--lang LANG] [--list] [--max-bans N] [--menu] [--min-score N]
                       [--program FILE] [--report-err] [--team-days N] [--team-from ID]
                       [--theme N] [--uninstall-timer] [-v] [--version] [--yes]

Shares the banned addresses between the LXC containers and VMs of the Proxmox host: a ban decided
on one server (score of nginx-log-audit.sh) is applied on the others with its expiry, a lift made
by hand is applied everywhere. Report only by default.

options:
  --anonymize        Anonymizes what is displayed (IP addresses, emails, identifiers, tokens) with
                     stable pseudonyms; key ANONYMIZE
  --apply            Send the bans and the lifts to the guests, after a question; without it,
                     report only; key APPLY
  --changelog        Show the change log
  --check            Report only, write nothing, even with APPLY=yes in the configuration (default
                     behaviour)
  -c, --config FILE  Configuration file to read ALONE (otherwise: /etc/default/pve-ban-sync.conf,
                     then the personal file .pve-ban-sync.conf; keys APPLY, EXCLUDE, GUESTS,
                     LANGUAGE, MAX_BANS, MIN_SCORE, PROGRAM, TEAM_DAYS, TEAM_FROM, VERBOSE)
  --config-merge     Rewrite the configuration file from the NEW default configuration (example of
                     the current language), keeping the values set in the file read until now; the
                     old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file
                     only). Then exit
  --exclude IDS      Guests never read nor changed, by number: 120,430; key EXCLUDE
  --guests IDS       The containers and VMs, by number (101,105,433) or « all » (default: every
                     running guest); key GUESTS
  -h, --help         show this help message and exit
  --history [DAYS]   Show the bans and lifts sent and the refusals of the last DAYS days (default:
                     30), then exit
  --install-timer    Install a systemd timer that runs every 15 minutes (report only until
                     APPLY=yes is in the configuration), then exit (root)
  --lang LANG        Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --list             Show the shared list written by the last run with --apply, then exit
  --max-bans N       At most N addresses banned, and N bans lifted, per run (default: 20); key
                     MAX_BANS
  --menu             interactive menu of the common operations (dialog if installed; terminal
                     required)
  --min-score N      Score from which a ban is shared (3 to 7, default: 3); key MIN_SCORE
  --program FILE     nginx-log-audit.sh in the guests (default: /opt/rlq-admin-tools/nginx-log-
                     audit.sh); key PROGRAM
  --report-err       Print at the end an error report to copy and paste (program, version, server,
                     failures, warnings)
  --team-days N      With --team-from: an address is protected N days after the last activity of
                     its user (1 to 100, default: 14); key TEAM_DAYS
  --team-from ID     Number of the guest of the Odoo site in service: the addresses of its signed-
                     in internal users (webmasters) are sent at each run to the other guests,
                     which never ban them; --check shows them only (default: none); key TEAM_FROM
  --theme N          Color theme: 0 = the colors of the terminal (default); 1 = dark background; 2
                     = light background; 3 = dark background, high contrast; 4 = light background,
                     high contrast (THEME in the configuration file or in app-default.conf)
  --uninstall-timer  Remove the timer of --install-timer, then exit
  -v, --verbose      Show each command run
  --version          show program's version number and exit
  --yes              With --apply: no question (scheduled tasks)
```
<!-- AIDE:FIN -->
