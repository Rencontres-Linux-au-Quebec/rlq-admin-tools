# pve-nightly-update.py - nightly updates of the containers and VMs

Updates the running LXC containers and VMs of a **Proxmox host**, one after the other, after their backups. The services are recorded before and compared after. Run it on the host, as root. The host itself is never updated nor rebooted.

```bash
pve-nightly-update.py                         # state of each server, nothing is changed
pve-nightly-update.py --apply --guests 104    # update one server, after a question
pve-nightly-update.py --install-timer         # every night, from 3:00 to 5:00
```

Try it on a development server first, then install the timer.

**For each server**:

1. Wait: no backup in progress (Proxmox, Odoo), no AIDE check, nobody in Odoo nor in a BigBlueButton meeting. A busy server is done later, and the next one is done in the meantime.
2. Checks: a backup of less than 30 hours, at least 2 GB free.
3. Record: open ports (`ss`), running services, Docker containers.
4. Update: `apt-get upgrade --with-new-pkgs`. No package is removed and changed configuration files are kept.
5. Reboot, only when needed and when nobody is connected (SSH, terminal opened from the host, Odoo, BigBlueButton). Otherwise it is delayed, and at the end of the window it is left to the next night.
6. Comparison: everything that ran before must be back, within 15 minutes.

What cannot be read counts as busy: a server is never rebooted blind.

**With a problem**, the run stops: the next servers are not touched. An e-mail is sent and an alert appears in `pve-dashboard.py`. It stays there, and the server is not updated again, until `--verify` finds everything back, or until `--accept --guests ID` says that the missing service was removed on purpose. An update or a reboot that was put off is shown in the dashboard too, without an e-mail.

**Hours**: `WINDOW` (`03:00-05:00`). No update starts in the last 20 minutes, no reboot in the last 10; a job that has started is finished. When the host was off at 3:00, nothing is done during the day. A server saved inside the window comes after its backup with `NOT_BEFORE=105=04:20`. The order is the one of `GUESTS`: put development before production.

**History**: `--history 7`, `journalctl -u pve-nightly-update.service`. The records before and after are kept 60 days in `/var/lib/pve-nightly-update/reports/`; the log of apt is in each server, in `/var/log/pve-nightly-update/`.

**Limits**: a forgotten SSH session delays the reboot every night (the dashboard names the account). An open port does not prove that the application works. Docker images are not updated. Nothing is restored automatically. To keep a package at its version: `apt-mark hold PACKAGE` in the server. A VM needs the QEMU guest agent; a Windows VM is left out.

Configuration: `/etc/default/pve-nightly-update.conf` then `~/.pve-nightly-update.conf`. Important keys: `WINDOW`, `GUESTS`, `EXCLUDE`, `NOT_BEFORE`, `REBOOT`, `MAIL_TO`.

<!-- AIDE:DEBUT -->
```text
usage: pve-nightly-update.py [--accept] [--anonymize] [--apply] [--backup-max-age HOURS]
                             [--busy-units UNITS] [--changelog] [--color WHEN] [-c FILE]
                             [--config-merge] [--exclude IDS] [--guests IDS] [-h]
                             [--history [DAYS]] [--ignore-ports PORTS] [--ignore-services NAMES]
                             [--install-timer] [--lang LANG] [--mail WHEN] [--mail-to ADDRESS]
                             [--menu] [--min-free MB] [--not-before ID=HH:MM] [--reboot WHEN]
                             [--report-err] [--scheduled] [--settle SECONDS] [--ssh-ignore NAMES]
                             [--theme N] [--uninstall-timer] [-v] [--verify] [--version]
                             [--window HH:MM-HH:MM] [--yes]

Updates the running LXC containers and VMs of the Proxmox host at night, one after the other,
after their backups: ports, services and disk are checked before, the reboot waits until nobody is
connected (SSH, BigBlueButton, Odoo), then everything that ran before must be back; otherwise an
e-mail and an alert in pve-dashboard.py. Without --apply: report only, nothing is changed. The
host itself is never updated.

options:
  --accept              With --guests: what is missing in these guests is wanted (service removed
                        on purpose); the alert is removed, then exit
  --anonymize           Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                        with stable pseudonyms; key ANONYMIZE
  --apply               Update the servers now, after a question; without it, report only
  --backup-max-age HOURS
                        No update of a guest without a backup of the last HOURS hours, by Proxmox
                        or by odoo-backup.sh (default: 30; 0: no check); key BACKUP_MAX_AGE
  --busy-units UNITS    Services that must be finished in the guest before an update or a reboot
                        (default: backup of Odoo, AIDE, apt); key BUSY_UNITS
  --changelog           Show the change log
  --color WHEN          Colors: auto = on a terminal only (default); always = in a pipe or a file
                        as well (--color always | less -R); never = none (COLOR in the
                        configuration file or in app-default.conf)
  -c, --config FILE     Configuration file to read ALONE (otherwise: /etc/default/pve-nightly-
                        update.conf, then the personal file .pve-nightly-update.conf; keys
                        BACKUP_MAX_AGE, BUSY_UNITS, COLOR, EXCLUDE, GUESTS, IGNORE_PORTS,
                        IGNORE_SERVICES, LANGUAGE, MAIL, MAIL_TO, MIN_FREE, NOT_BEFORE, REBOOT,
                        SETTLE, SSH_IGNORE, THEME, VERBOSE, WINDOW)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --exclude IDS         Guests never updated, by number: 120,430; key EXCLUDE
  --guests IDS          The containers and VMs, by number, in the order of the updates
                        (104,102,105) or « all » (default: every running guest, by number); key
                        GUESTS
  -h, --help            show this help message and exit
  --history [DAYS]      Show the updates of the last DAYS days (default: 30), then exit
  --ignore-ports PORTS  Ports left out of the comparison: tcp/9999 udp/16384-32768 (default:
                        udp/16384-32768, sound and video of BigBlueButton); key IGNORE_PORTS
  --ignore-services NAMES
                        Services left out of the comparison (* allowed), besides those that stop
                        by themselves; key IGNORE_SERVICES
  --install-timer       Install a systemd timer that updates the servers every night at the start
                        of WINDOW, then exit (root)
  --lang LANG           Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --mail WHEN           E-mail at the end of a run: problems (default), always or never; key MAIL
  --mail-to ADDRESS     Recipient of the e-mail (default: root, forwarded by Proxmox to the
                        address of root@pam); key MAIL_TO
  --menu                interactive menu of the common operations (dialog if installed; terminal
                        required)
  --min-free MB         No update when a disk of the guest has less free space (default: 2048;
                        /boot: 300 at most); key MIN_FREE
  --not-before ID=HH:MM
                        With --scheduled: guests not updated before a given time, after their own
                        backup: 105=04:20; key NOT_BEFORE
  --reboot WHEN         Reboot after the update: needed = when the system asks for it or when
                        programs still use replaced files (default), always, or never; key REBOOT
  --report-err          Print at the end an error report to copy and paste (program, version,
                        server, failures, warnings)
  --scheduled           With --apply: only inside WINDOW, and no new update nor reboot at its end
                        (what the timer runs)
  --settle SECONDS      After a reboot, time left to the services to come back (60 to 3600,
                        default: 900); key SETTLE
  --ssh-ignore NAMES    Accounts whose SSH sessions do not delay a reboot (account of a robot);
                        key SSH_IGNORE
  --theme N             Color theme: 0 = the colors of the terminal (default); 1 = dark
                        background; 2 = light background; 3 = dark background, high contrast; 4 =
                        light background, high contrast (THEME in the configuration file or in
                        app-default.conf)
  --uninstall-timer     Remove the timer of --install-timer, then exit
  -v, --verbose         Show each command run, and the names of the services
  --verify              Look again at the problems of the last run; the alert disappears when
                        every service is back. Then exit
  --version             show program's version number and exit
  --window HH:MM-HH:MM  Hours of the nightly updates, local time (default: 03:00-05:00); after a
                        change: --install-timer again; key WINDOW
  --yes                 With --apply: no question (scheduled tasks)
```
<!-- AIDE:FIN -->
