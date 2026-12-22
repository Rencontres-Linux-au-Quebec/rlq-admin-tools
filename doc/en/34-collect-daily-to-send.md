# collect-daily-to-send.sh - one file to send every day

Creates on the Proxmox host a `.tar` file that holds all that is needed to analyse the servers: attacks, bans, accounts, errors, firewall, disks, backups. It runs [collect-all-advise.sh](28-collect-all-advise.md), then adds the state of the host and **what changed since the last time**. It changes nothing in the guests.

> **Rights**: root, on the Proxmox host. The file holds real addresses, names and e-mails: send it only to a person or a service that you trust.

## To start

```bash
sudo collect-daily-to-send.sh                     # creates the file of the day (several minutes)
sudo collect-daily-to-send.sh --install-timer     # creates it every day at TIMER_TIME (06:00)
```

The file is `~/audit/collect-daily-to-send/collect-daily-to-send.HOST.YYYY-MM-DD.tar` (mode 600, owned by the user who ran sudo). The last 7 are kept (`--keep`).

## What the file holds

| Item | Content |
|---|---|
| `README.txt` | the reading order and the question to ask |
| `MANIFEST.txt` | period, versions, **what is missing**, size and SHA-256 of each file |
| `changes.txt` | what changed since the previous file: accounts, open ports, firewall, SSH, certificates, addresses, Docker (without the bans) |
| `host/` | overview of `pve-watch.py`, health of the disks, storages, warnings of the journal, configuration of Proxmox (passwords and tokens masked) |
| `state/MACHINE/` | firewall, ports, accounts, certificates and disks of each machine |
| `archives/` | reports, raw logs of the last `LOG_DAYS` days, SQL injection evidence |
| `collection.txt` | what `collect-all-advise.sh` displayed |

The raw logs are limited to 3 days (`--log-days`) to keep a file that is easy to send. The complete archives are still those of `collect-all-advise.sh`, in `/var/lib/collect-all-advise/`.

## Configuration

Files read: `/etc/default/collect-daily-to-send.conf`, then `~/.collect-daily-to-send.conf`. Main keys: `DAYS`, `LOG_DAYS`, `DEST`, `KEEP`, `TIMER_TIME`. The settings of the collection (machines, anonymization of the reports, addresses of the VMs) are those of `collect-all-advise.conf`.

## All the options

<!-- AIDE:DEBUT -->
```text
Usage: collect-daily-to-send.sh [OPTION]...
One .tar file to send every day for the analysis of the servers (Proxmox host, root).

Options (alphabetical order):
  --changelog                  change log of this program
  -c, --config FILE            this configuration file ONLY
  --config-merge               rewrites the configuration file from the NEW default configuration, keeping its values, then exits
  --days N                     period of the reports in days, 1 to 366 (default 2; key DAYS)
  --dest DIR                   folder of the file to send (default: ~/audit/collect-daily-to-send; key DEST)
  -h, --help                   show this help and exit
  --install-timer              install a daily systemd timer at TIMER_TIME (root)
  --keep N                     number of files kept, 1 to 366 (default 7; key KEEP)
  --lang fr|en                 language of the messages and the reports (key LANGUAGE)
  --log-days N                 raw logs of the last N days, 1 to 366 (default 3; key LOG_DAYS)
  --menu                       interactive menu of the common operations (dialog if installed; terminal required)
  --report-err                 error report to copy and paste at the end
  --theme N                    color theme, 0 to 4: 0 terminal colors (default; key THEME)
  --uninstall-timer            remove the systemd timer (root)
  -v, --verbose                show each command run (key VERBOSE)
  --version                    show the version and exit


Exit codes: 0 complete; 1 file created but incomplete, or failure; 2 usage.
```
<!-- AIDE:FIN -->
