# pve-dashboard.py - live dashboard of a Proxmox host and its guests

Run it **on the Proxmox host**, as root. Every LXC container and VM on one screen, refreshed every minute, problems first. Read-only.

Before the first run: in each server, with an up-to-date suite, `app-log-live.py --install-service` (or `systemctl restart app-log-live` when it is there already); on the host, `pve-watch.py --install-timer`.

```bash
pve-dashboard.py                 # the live screen
pve-dashboard.py --interval 30   # refreshed every 30 seconds
pve-dashboard.py --once          # once, then exit (--json: for another program)
```

Keys: arrows then Enter open the `app-log-live.py` of a container (quitting it comes back to the dashboard); `d` every problem; `r` refresh now; `q` quit.

Below the table, the problems are in columns: state, number, server, then the problem. The same problem of several servers is written once. A line that starts with `$` gives the command to run.

Where the data comes from:

- **CPU, memory, disk**: the figures that Proxmox measures already, read in one file of `/etc/pve`.
- **Health, errors, attacks, bans** (last hour): `/var/lib/app-log-live/dashboard.json`, written every minute by the service `app-log-live` of each server; read directly in a container, by the QEMU guest agent in a VM.
- **Disk of a VM**: Proxmox does not measure it, the VM is asked at the same time.
- **Memory of a VM**: asked to the VM, without the cache (total minus `available` of the command `free`), because Proxmox counts the cache as used. When the VM does not answer, the figure of Proxmox is shown with `≤`: a maximum, never an alert.
- **Memory of the host**: without the ZFS cache, shown apart, because it is given back when needed.
- **When the guest agent of a VM does not answer**: ssh with the account of `collect-all-advise.sh` (`SSH_USER`, `VM_HOST_430=ADDRESS`, and `VM_PORT_430` when the port is not 22, in `/etc/default/collect-all-advise.conf`).
- **Backups, certificates, updates**: the last run of `pve-watch.py`, every 15 minutes. It sends the alerts; the dashboard does not.
- **Nightly updates**: the last run of `pve-nightly-update.py`: a service that did not come back, an update or a reboot put off, a run that was cut.

A server whose data is more than 3 minutes old is marked **NO NEWS**, never OK. "no service": the service `app-log-live` never wrote in this server, only the figures of Proxmox are known. A narrow terminal loses the columns on the right.

**Limits**: A Windows VM is not read: only the figures of Proxmox are shown. Enter does not open a VM, because the guest agent gives no terminal: the dashboard shows the command to run through ssh.

Configuration: `/etc/default/pve-dashboard.conf` then `~/.pve-dashboard.conf`. Important keys: `INTERVAL`, `GUESTS`, `EXCLUDE`.

<!-- AIDE:DEBUT -->
```text
usage: pve-dashboard.py [--anonymize] [--changelog] [-c FILE] [--config-merge] [--exclude IDS]
                        [--guests IDS] [-h] [--interval SECONDS] [--json] [--lang LANG] [--menu]
                        [--once] [--report-err] [--theme N] [-v] [--version]

Live dashboard of the Proxmox host and of its LXC containers and VMs: figures of Proxmox, health,
errors, attacks and bans of the last hour, updates to run, refreshed every minute. Read-only.

options:
  --anonymize         Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                      with stable pseudonyms; key ANONYMIZE
  --changelog         Show the change log
  -c, --config FILE   Configuration file to read ALONE (otherwise: /etc/default/pve-
                      dashboard.conf, then the personal file .pve-dashboard.conf; keys EXCLUDE,
                      GUESTS, INTERVAL, LANGUAGE, THEME, VERBOSE)
  --config-merge      Rewrite the configuration file from the NEW default configuration (example
                      of the current language), keeping the values set in the file read until now;
                      the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file
                      only). Then exit
  --exclude IDS       Guests not shown, by number: 120,430; key EXCLUDE
  --guests IDS        The containers and VMs, by number (101,105,433) or « all » (default: all,
                      templates left out); key GUESTS
  -h, --help          show this help message and exit
  --interval SECONDS  Seconds between two refreshes (10 to 3600, default: 60); key INTERVAL
  --json              Print the data once as JSON (for another program), then exit
  --lang LANG         Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --menu              interactive menu of the common operations (dialog if installed; terminal
                      required)
  --once              Show the dashboard once, then exit (always so without a terminal); exit code
                      2 with a problem, 1 with something to watch
  --report-err        Print at the end an error report to copy and paste (program, version,
                      server, failures, warnings)
  --theme N           Color theme: 0 = the colors of the terminal (default); 1 = dark background;
                      2 = light background; 3 = dark background, high contrast; 4 = light
                      background, high contrast (THEME in the configuration file or in app-
                      default.conf)
  -v, --verbose       Show each command run (with --once)
  --version           show program's version number and exit
```
<!-- AIDE:FIN -->
