# glances-events.py - history of the events of Glances, kept on disk

Records the events of Glances all the time (disk waits, memory, processor, swap, load) and makes a report of them, taken every morning by [collect-daily-to-send.sh](34-collect-daily-to-send.md).

> **Rights**: root to record and to read the history. No network port is opened.

## Contents

- [Why a recording](#why-a-recording)
- [Getting started](#getting-started)
- [Reading the report](#reading-the-report)
- [Configuration](#configuration)
- [Limits](#limits)
- [All the options](#all-the-options)

## Why a recording

Glances keeps its events in the memory of one session, ten at most: they are gone when it is closed. Its server mode (`glances -s`, the service installed by Debian) measures only when a client asks. In the morning, there is nothing to ask it about the night.

## Getting started

```bash
sudo glances-events.py --install-service   # once: records from now on and at each start
sudo glances-events.py                     # report of the last day
sudo glances-events.py --days 7            # report of the last 7 days
```

On a Proxmox host, `system-hardening.sh --update` (1.32) installs this recording too, and stops the service `glances` of Debian.

The thresholds are those of the configuration of Glances (`glances.conf`): the same events as on its screen.

## Reading the report

On a terminal, the colors say where to look (1.2). They do not follow the word CRITICAL of Glances, which comes with almost every wait for the disks:

| Value | Yellow: to watch | Red: look here first |
|---|---|---|
| Duration of an event | 10 minutes | 30 minutes, when the event is CRITICAL |
| Maximum of CPU_IOWAIT | 10 % | 20 % |
| Maximum of MEM | 80 % | 90 % |
| Maximum of MEMSWAP | 50 % | 80 % |
| Maximum of CPU | 80 % | 95 % |
| Total time of a type | 10 % of the recorded time | 30 %, with at least one CRITICAL |
| Use of a disk | 70 % | 90 % |
| Waiting for the disks, the processor, the memory | 5 %, 10 %, 2 % | 15 %, 25 %, 10 % |

An event under these limits is gray, on its whole line. The most active container or VM and the busiest hour are in bold. Without a terminal (file, pipe) or with `NO_COLOR`, there is no color; to keep them in `less`: `glances-events.py --color always | less -R`. `--theme` adapts the colors to the background of the terminal.

- **Recorded: N % of the period**: the periods without a measure are named. "No event" is said only of what was recorded.
- **CPU_IOWAIT**: by default, Glances writes CRITICAL as soon as one single processor waits for the disks, that is 100 divided by the number of processors (2.1 % with 48). Look at the total time, the maximum and the hours.
- **MEM**: on a ZFS host, the ARC cache counts as used memory, although it is freed when needed. A WARNING without swap (MEMSWAP) is often normal.
- **Main processes**: those that read or write the most (CPU_IOWAIT), or use the most memory or processor. Glances gives them for CRITICAL only. `kvm` is a VM: the line "meanwhile" says which one.
- **Meanwhile** (1.1, Proxmox host): the two containers or VMs that were the most active during the event, and the busiest disk. For a guest on ZFS, the reads served by the cache count too. An `rsync` run on the host belongs to no guest.
- **What limits the server** (1.1): hour by hour, day and night, the part of the time when tasks waited for the disks, the processor or the memory (PSI of the kernel). It is the best measure of a bottleneck: it does not depend on the number of processors. Same limits as [host-perf-audit.py](18-host-perf-audit.md), which then gives the cause and the settings.

Exit code: 0; 1 when the recording is stopped or absent; 2 for an error.

## Configuration

`/etc/default/glances-events.conf`, then `~/.glances-events.conf`. Important keys: `INTERVAL` (seconds between two measures), `KEEP_DAYS` (history kept, 183 days). History: `/var/lib/glances-events/events-YYYY-MM.jsonl`.

## Limits

- An event shorter than 6 seconds is not kept by Glances.
- An event is in the history 30 seconds after its end; before that, the report shows it as "ongoing".

## All the options

<!-- AIDE:DEBUT -->
```text
usage: glances-events.py [--anonymize] [--changelog] [-c FILE] [--config-merge] [--days N] [-h]
                         [--install-service] [--interval SECONDS] [--json] [--keep-days N]
                         [--lang LANG] [--menu] [--record] [--report-err] [--theme N]
                         [--uninstall-service] [-v] [--version]

Keeps on disk the history of the events of Glances (processor, disk waits, memory, swap, load),
which Glances itself forgets when it is closed, and gives its report: totals per type, busiest
hours, main processes, events.

options:
  --anonymize          Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                       with stable pseudonyms; key ANONYMIZE
  --changelog          Show the change log
  -c, --config FILE    Configuration file to read ALONE (otherwise: /etc/default/glances-
                       events.conf, then the personal file .glances-events.conf; keys DAYS,
                       INTERVAL, KEEP_DAYS, LANGUAGE, THEME, VERBOSE)
  --config-merge       Rewrite the configuration file from the NEW default configuration (example
                       of the current language), keeping the values set in the file read until
                       now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                       that file only). Then exit
  --days N             Period of the report in days, 1 to 366 (default: 1); key DAYS
  -h, --help           show this help message and exit
  --install-service    Install and start the service that records the events (--record), at each
                       start of the server too (root)
  --interval SECONDS   Seconds between two measures of --record (2 to 60, default: 5); key
                       INTERVAL
  --json               Print the report as JSON with every event (for another program), then exit
  --keep-days N        Days of history kept by --record (31 to 3660, default: 183); key KEEP_DAYS
  --lang LANG          Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --menu               interactive menu of the common operations (dialog if installed; terminal
                       required)
  --record             Record the events until it is stopped (what the service runs)
  --report-err         Print at the end an error report to copy and paste (program, version,
                       server, failures, warnings)
  --theme N            Color theme: 0 = the colors of the terminal (default); 1 = dark background;
                       2 = light background; 3 = dark background, high contrast; 4 = light
                       background, high contrast (THEME in the configuration file or in app-
                       default.conf)
  --uninstall-service  Stop and remove the service; the history is kept (root)
  -v, --verbose        Show each command run
  --version            show program's version number and exit
```
<!-- AIDE:FIN -->
