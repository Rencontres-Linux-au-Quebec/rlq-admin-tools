# collect-daily-to-send.sh - one file to send every day

Creates on the Proxmox host a `.tar` file that holds all that is needed to analyse the servers: attacks, bans, accounts, errors, firewall, disks, backups. It runs [collect-all-advise.sh](28-collect-all-advise.md), then adds the state of the host and **what changed since the last time**. The collection changes nothing in the guests; only the programs that you put in `RUN_1`, `RUN_2`... may do so.

> **Rights**: root, on the Proxmox host. The file holds real addresses, names and e-mails: send it only to a person or a service that you trust.

## To start

```bash
sudo collect-daily-to-send.sh                     # creates the file of the day (several minutes)
sudo collect-daily-to-send.sh --setup             # asks the questions of the first run again
sudo collect-daily-to-send.sh --install-timer     # creates it every day at TIMER_TIME (06:30)
```

**On the first run**, on a terminal, the program asks a few questions (Enter keeps the suggested value), shows the result, then writes `/etc/default/collect-daily-to-send.conf`. It then offers the timer and a first collection. Without a terminal it asks nothing and writes nothing. `--setup` keeps the other settings of the file and first makes a copy of it.

The file is `~/audit/collect-daily-to-send/collect-daily-to-send.HOST.YYYY-MM-DD__HH.tar`; HH is the hour of the start (owned by root, readable by `SEND_USER` through an ACL). The last 7 are kept (`--keep`): with two collections a day, 7 files cover 3 or 4 days only.

The `.tar` is not compressed into a `.tar.xz`: the archives inside already are. Measured on a real file: 40.3 MB against 39.7 MB, 1.4 % less.

## What the file holds

| Item | Content |
|---|---|
| `README.txt` | the reading order and the question to ask |
| `status.txt` | **status of each program**: those run before the collection, the timers of each machine, the files that they must write |
| `programs/` | complete output of the programs run before the collection |
| `errors/` | detail of each timer that did not end with code 0: its report, then its journal |
| `MANIFEST.txt` | period, versions, **what is missing**, size and SHA-256 of each file |
| `changes.txt` | what changed since the previous file: accounts (system, Greenlight and Odoo, without e-mail), open ports, firewall, SSH, certificates, addresses, Docker containers (image and state: running, stopped with its code), result of chkrootkit (without the bans) |
| `host/` | overview of `pve-watch.py`, health of the disks, storages, warnings of the journal, configuration of Proxmox (passwords and tokens masked) |
| `host/glances-events.txt` | events of Glances during the period: totals, busiest hours, processes. Needs `glances-events.py --install-service` on the host ([glances-events.py](38-glances-events.md)) |
| `state/MACHINE/` | firewall, ports, accounts, certificates, disks, timers (`timers.txt`) result of chkrootkit (`chkrootkit.txt`) and new file changes seen by AIDE (`integrity.txt`, with `system-hardening.sh` 1.30) of each machine |
| `state/MACHINE/log-summary.txt` | summary of the systemd journal of the machine: kernel problems, services in failure, **new messages** (absent from the 7 days before), messages on the rise, services gone silent. Grouped messages, without address, e-mail or password. Needs an up-to-date suite in the machine |
| `archives/` | reports, raw logs of the last `LOG_DAYS` days, SQL injection evidence |
| `collection.txt` | what `collect-all-advise.sh` displayed |

The raw logs are limited to 3 days (`--log-days`) to keep a file that is easy to send. The complete archives are still those of `collect-all-advise.sh`, in `/var/lib/collect-all-advise/`.

## Programs run every morning

`RUN_1`, `RUN_2`, etc., in the configuration, name programs of the suite run **before** the collection, one after the other. Their output is then complete in the file of the day, and one timer is enough.

```bash
# /etc/default/collect-daily-to-send.conf
RUN_1=pve-security-audit.py --html-odoo --html-odoo-lxc 105 --apply-security --apply-updates
SEND_USER=alice
TIMER_TIME=06:30
```

`--apply-security` and `--apply-updates` install upgrades in the guests. To make another file during the day without running these programs again: `--no-run`.

In `status.txt`, `[OK]`: done, file present and recent. `[ATTN]`: the program found something (code 1, or 2 for `pve-watch`), or the file is old. `[FAIL]`: failure, stopped timer or missing file. Under a timer or a program that is not `[OK]`, the lines `>` give the cause; the complete detail is in `errors/`. A `[FAIL]` does not make `collect-daily-to-send.service` fail: the service fails only when the file is not created.

## Disk space of the host

Before it starts, the program looks at `/var` and `/home`, and at the file systems of the working folder and of `DEST` when they are elsewhere. In `status.txt`: `[FAIL]` below `MIN_FREE_MB` (2048 MB), `[ATTN]` below twice that, from 90 % used, or when the files to keep (`KEEP`) would not fit. When there is not enough space for the collection itself (512 MB + 12 times the last file), nothing is run, no file is created and the exit code is 1.

## Transfer of the file

`SEND_USER` (or `--send-user`) is the account of the host that transfers the file. An ACL gives it the right to read the file and to go through its folders, never to write. The access is checked at the end. The folder `/root` is never opened: choose `DEST` elsewhere.

## Configuration

Files read: `/etc/default/collect-daily-to-send.conf`, then `~/.collect-daily-to-send.conf`. Main keys: `RUN_1`..., `SEND_USER`, `DEST`, `TIMER_TIME`, `DAYS`, `LOG_DAYS`, `KEEP`. The settings of the collection (machines, anonymization of the reports, addresses of the VMs) are those of `collect-all-advise.conf`.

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
  --no-run                     do not run the programs RUN_1, RUN_2... of the configuration: collection only
  --report-err                 error report to copy and paste at the end
  --send-user USER             account that transfers the file: read access by ACL (default: the user of sudo; key SEND_USER)
  --setup                      ask the questions of the first run, write the configuration file, then exit (terminal required)
  --theme N                    color theme, 0 to 4: 0 terminal colors (default; key THEME)
  --uninstall-timer            remove the systemd timer (root)
  -v, --verbose                show each command run (key VERBOSE)
  --version                    show the version and exit


Exit codes: 0 complete; 1 file not created; 2 usage; 3 file created, but incomplete or with [FAIL] in status.txt.
```
<!-- AIDE:FIN -->
