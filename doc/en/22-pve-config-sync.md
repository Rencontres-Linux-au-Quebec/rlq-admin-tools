# pve-config-sync.py - common files of /etc/default from the Proxmox host to every guest

Run it **on the Proxmox host**, as root. It sends the common configuration files of `/etc/default` of the host to every LXC container and VM:

* a file **missing** in a guest is installed (same content, same mode: a file in mode 600 stays private);
* a file that **exists** is **merged**: the entries of the host that the guest does not have are added at its end (a `KEY=value` line by its key, a line of a list such as `nginx-tools-white-list.conf` by its address); the values of the guest are kept (database name, local settings);
* `--force` replaces the file of the guest by the one of the host instead.

A file whose comments alone differ is shown as `[OK]` ("same settings") and is not touched. Every changed file is kept first as `/etc/default/old-cfg/FILE.bak-YYYYMMDD-HHMMSS` in the guest, and every change goes to `/var/lib/pve-config-sync/history.tsv` (`--history`). Containers are reached with `pct exec`, VMs with the QEMU guest agent (`qm set ID --agent enabled=1` and the `qemu-guest-agent` package in the VM). Stopped guests, templates and Windows VMs are left out, with the reason.

When the white list, the places, the bots or the CMS list changed in a guest, `APPLY_COMMAND` (default `nginx-hardening.sh --update --yes`) is run there so that nginx and fail2ban use them; `--no-apply` skips it.

```bash
pve-config-sync.py                         # what would change in each guest, then the question
pve-config-sync.py --check                 # report only (exit code 1 when a guest lacks something)
pve-config-sync.py --diff --guests 105     # the differences, secret values hidden
pve-config-sync.py --force --files nginx-tools-white-list.conf --guests 105,433
pve-config-sync.py --install-timer         # every day at 04:41, without a question
```

Configuration: `/etc/default/pve-config-sync.conf` then `~/.pve-config-sync.conf`. Important keys: `FILES` (what is sent), `GUESTS` and `EXCLUDE` (where), `APPLY_COMMAND`.

`app-health-check.conf` mixes common settings and settings of one server (database, public name, test password): only its common keys are sent (`NOTIFY_EMAIL_*`, `NOTIFY_NTFY_URL`, `NOTIFY_WEBHOOK_URL`, `SMTP_*`), when the guest does not have them. A guest that uses another SMTP relay does not receive the `SMTP_*` keys. `--force` never replaces this file.

The result is left in each guest, for the `UPD-CFG` indicator of `app-log-live.py`: at each synchronization, or with `--check --mark` (what `pve-watch.py` runs).

<!-- AIDE:DEBUT -->
```text
usage: pve-config-sync.py [--anonymize] [--apply-command CMD] [--changelog] [--check] [-c FILE]
                          [--config-merge] [--diff] [--exclude IDS] [--files LIST] [--force]
                          [--guests IDS] [-h] [--history [DAYS]] [--install-timer] [--lang LANG]
                          [--mark] [--menu] [--no-apply] [--report-err] [--source FOLDER]
                          [--theme N] [--uninstall-timer] [-v] [--version] [--yes]

Installs the common configuration files of /etc/default of the Proxmox host in every LXC container
and VM where they are missing, and merges them where they exist (the entries of the host are
added, the values of the guest are kept).

options:
  --anonymize          Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                       with stable pseudonyms; key ANONYMIZE
  --apply-command CMD  Command run in a guest whose lists of nginx-tools changed (white list,
                       places, bots, CMS) when its program is there; empty: none (default:
                       /opt/rlq-admin-tools/nginx-hardening.sh --update --yes); key APPLY_COMMAND
  --changelog          Show the change log
  --check              Report only, write nothing; exit code 1 when a guest lacks a file or
                       entries of the host (for pve-watch.py)
  -c, --config FILE    Configuration file to read ALONE (otherwise: /etc/default/pve-config-
                       sync.conf, then the personal file .pve-config-sync.conf; keys
                       APPLY_COMMAND, EXCLUDE, FILES, GUESTS, LANGUAGE, SOURCE, VERBOSE)
  --config-merge       Rewrite the configuration file from the NEW default configuration (example
                       of the current language), keeping the values set in the file read until
                       now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                       that file only). Then exit
  --diff               Show the differences between each file of a guest and the one of the host
                       (passwords, tokens and keys hidden)
  --exclude IDS        Guests never touched, by number: 120,430; key EXCLUDE
  --files LIST         Names of the files of /etc/default to send (default: app-default.conf
                       nginx-tools-white-list.conf nginx-tools-ip-location.conf nginx-tools-
                       mail.conf nginx-tools-bot-exempt.conf nginx-tools-cms.conf app-health-
                       check.conf); key FILES
  --force              Replace a file that differs by the one of the host (the old one kept as
                       FILE.bak-DATE) instead of merging it
  --guests IDS         The containers and VMs, by number (101,105,433) or « all » (default: every
                       running guest); key GUESTS
  -h, --help           show this help message and exit
  --history [DAYS]     Show the changes made in the guests during the last DAYS days (default:
                       30), then exit
  --install-timer      Install a systemd timer that merges every day at 04:41 (--yes), then exit
                       (root)
  --lang LANG          Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --mark               With --check: leave the result in each guest, for the UPD-CFG indicator of
                       app-log-live.py (always done when files are sent)
  --menu               interactive menu of the common operations (dialog if installed; terminal
                       required)
  --no-apply           Do not run APPLY_COMMAND in the guests whose lists changed
  --report-err         Print at the end an error report to copy and paste (program, version,
                       server, failures, warnings)
  --source FOLDER      Folder of the files to send (default: /etc/default); key SOURCE
  --theme N            Color theme: 0 = the colors of the terminal (default); 1 = dark background;
                       2 = light background; 3 = dark background, high contrast; 4 = light
                       background, high contrast (THEME in the configuration file or in app-
                       default.conf)
  --uninstall-timer    Remove the timer of --install-timer, then exit
  -v, --verbose        Show each command run
  --version            show program's version number and exit
  --yes                Write without a question (scheduled tasks)
```
<!-- AIDE:FIN -->
