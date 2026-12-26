# pve-watch.py - overview of a Proxmox server and of all its guests

Run it **on the Proxmox host**, as root. One table for the host and every container and VM, then the problems found, worst first, each with the command to look closer.

```bash
pve-watch.py                       # the table and the problems (about 5 seconds per running guest)
pve-watch.py --no-inside           # what Proxmox knows only (a few seconds)
pve-watch.py --install-timer       # every 15 minutes, alerts when something is new
pve-watch.py --alert-history 7     # what appeared or disappeared during the last 7 days
pve-watch.py --json                # the same overview for another program
```

When a problem is found, the program ends with code 1 (to watch) or 2 (problem): `pve-watch.service` is not marked as failed for that. It is marked as failed only when the program itself could not do its work (code 3).

## What is looked at

* **Host**: memory, storages almost full (`STORAGE_WARN`, 85 %), ZFS pools (`zpool status -x`), failed services, Proxmox tasks that failed during the last 24 hours (backups, migrations, starts), age of the last backup of each guest (`BACKUP_MAX_AGE`, 36 hours; `BACKUP_EXCLUDE` for the guests saved another way, such as an Odoo saved by `odoo-backup.sh`), `host-perf-audit.py --health` (SMART counters, kernel messages), metric server.
* **Certificate of the web interface** (port 8006): about to expire, never obtained from Let's Encrypt, name not covered, or port 80 closed although Let's Encrypt needs it (see below).
* **Each guest**: stopped although it starts with the host, memory and disk almost full, restarted recently, locked.
* **Inside each running guest**, read-only (`pct exec`, QEMU guest agent): failed services, **firewall inactive**, fail2ban stopped, restart required, security updates, full file systems, version of the suite in `/opt/rlq-admin-tools` compared with the host, new alerts of `web-monitor.py` and `app-log-live.py` (their `alert-history*.tsv`).
* **Common files of `/etc/default`** missing or incomplete in a guest (`pve-config-sync.py --check`).

## Alerts

With `--notify` (what the timer runs), an alert goes out only when a problem is **new**, a reminder after 24 hours, and one message when everything is back to normal: system journal (`journalctl -t pve-watch`), e-mail to `MAIL_TO` (root by default: Proxmox forwards it to the address of root@pam) and the Odoo thread `CHAT_THREAD` (default `Odoo-Erreurs/Linux`) through `odoo-chat-post.py` when it is configured on the host. Every problem that appears or disappears is kept in `/var/lib/pve-watch/alert-history.tsv` (6 months).

## Certificate of the web interface

### Host reached through Tailscale: no port to open

```bash
pve-watch.py --tailscale-setup     # shows the commands, then asks before doing anything
```

To use when the interface is open through the Tailscale VPN only. The option asks Tailscale for the certificate of the name of the host (`https://NAME.NETWORK.ts.net:8006`), gives it to Proxmox and installs the timer `pve-watch-cert.timer`, which renews it. It also removes the ACME configuration of Proxmox and the rule of the port 80 created by `--acme-setup`. To enable first, in the admin console of Tailscale, page DNS: MagicDNS and HTTPS Certificates.

### Host reached through the Internet: validation by the port 80

```bash
pve-watch.py --acme-setup                                  # shows the commands, then asks before doing anything
pve-watch.py --acme-setup --acme-domain pve.example.org    # when no name is set in Proxmox yet
```

Let's Encrypt checks the name by a connection to the port 80 of the host. The option opens this port in the firewall of Proxmox, waits until the rule is active, orders the certificate and checks that it is in place. It stops before any change when a program already listens on the port 80, when the name is not in the DNS or when there is no ACME account.

The port stays open, because Proxmox needs it at each renewal; nothing listens on it outside the validation. With a DNS plugin (`acmedomain0: name,plugin=...`), no port is opened.

The check runs each time: alert `CERT_WARN` days before the expiry (20 by default; Proxmox renews from 30).

## Mail of the host

`pve-watch.py` reports the messages of the host that the other server refused during the last 24 hours, with the reason: alerts may be among them.

```bash
pve-watch.py --postfix-ipv4     # Postfix sends over IPv4 only; shows the commands, then asks
```

To use when Gmail refuses the mail sent over IPv6 by a server without a PTR record. Gmail also wants an SPF or DKIM record: the program then shows the TXT record to add to the DNS.

## Graphs: InfluxDB and Grafana

`pve-watch.py` says what is wrong now; the **history** (CPU, memory, disks, network of the host and of each guest over weeks) comes from the metric server built into Proxmox, sent to InfluxDB and drawn by Grafana.

1. Create a Debian container (2 cores, 2 GiB, 20 GiB of disk is enough), install `influxdb2` from the official repository of InfluxData and `grafana` from apt.grafana.com.
2. In the container: `influx setup --org proxmox --bucket proxmox --username admin --retention 90d`, then a token that can only write: `influx auth create --org proxmox --write-bucket BUCKET_ID --description proxmox-write` (`influx bucket list` gives BUCKET_ID), and one that can only read for Grafana (`--read-bucket`).
3. On the host, in `/etc/default/pve-watch.conf` (mode 600): `METRICS_SERVER=address of the container` and `METRICS_TOKEN=the write token`; then `pve-watch.py --metrics-setup`.
4. In Grafana: data source InfluxDB, query language Flux, organization `proxmox`, the read token; then import a "Proxmox VE" dashboard made for InfluxDB 2 from grafana.com/grafana/dashboards.

Configuration: `/etc/default/pve-watch.conf` then `~/.pve-watch.conf`.

<!-- AIDE:DEBUT -->
```text
usage: pve-watch.py [--acme-domain NAME] [--acme-setup] [--alert-history [DAYS]] [--anonymize]
                    [--backup-exclude IDS] [--backup-max-age HOURS] [--cert-warn DAYS]
                    [--changelog] [--chat-thread CHANNEL/THREAD] [-c FILE] [--config-merge]
                    [--disk-warn PERCENT] [--exclude IDS] [--guests IDS] [-h] [--install-timer]
                    [--json] [--lang LANG] [--mail-to ADDRESS] [--mem-warn PERCENT] [--menu]
                    [--metrics-bucket NAME] [--metrics-id ID] [--metrics-org NAME]
                    [--metrics-port PORT] [--metrics-proto PROTO] [--metrics-server HOST]
                    [--metrics-setup] [--no-config-check] [--no-host-health] [--no-inside]
                    [--notify] [--postfix-ipv4] [--report-err] [--storage-warn PERCENT]
                    [--tailscale-renew] [--tailscale-setup] [--tasks-hours HOURS] [--theme N]
                    [--uninstall-timer] [-v] [--version] [--yes]

Overview of a Proxmox VE server: the host and every container and VM in one table, then the
problems found (pools, storages, failed tasks, backups, services, firewall, updates, full disks,
alerts of the programs of the suite), with alerts when something new appears.

options:
  --acme-domain NAME    With --acme-setup: public name of the host (default: the names already set
                        in Proxmox, otherwise the full name of the host); key ACME_DOMAIN
  --acme-setup          Get the certificate of Let's Encrypt for the web interface of Proxmox:
                        opens the port 80 of the host in the firewall of Proxmox (needed at each
                        renewal too), then orders the certificate; shows the commands and asks
                        first. Then exit
  --alert-history [DAYS]
                        Show the problems that appeared or disappeared during the last DAYS days
                        (default: 7), then exit
  --anonymize           Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                        with stable pseudonyms; key ANONYMIZE
  --backup-exclude IDS  Guests saved another way (odoo-backup.sh...): no alert on their Proxmox
                        backups; key BACKUP_EXCLUDE
  --backup-max-age HOURS
                        Alert when the last backup of a guest is older (default: 36; 0: no check);
                        key BACKUP_MAX_AGE
  --cert-warn DAYS      Alert when the certificate of the web interface expires within DAYS days
                        (default: 20, Proxmox renews it from 30; 0: no check); key CERT_WARN
  --changelog           Show the change log
  --chat-thread CHANNEL/THREAD
                        With --notify: Odoo discussion thread of the alerts, through odoo-chat-
                        post.py (default: Odoo-Erreurs/Linux; empty: none); key CHAT_THREAD
  -c, --config FILE     Configuration file to read ALONE (otherwise: /etc/default/pve-watch.conf,
                        then the personal file .pve-watch.conf; keys ACME_DOMAIN, BACKUP_EXCLUDE,
                        BACKUP_MAX_AGE, CERT_WARN, CHAT_THREAD, DISK_WARN, EXCLUDE, GUESTS,
                        LANGUAGE, MAIL_TO, MEM_WARN, METRICS_*, NO_CONFIG_CHECK, NO_HOST_HEALTH,
                        NO_INSIDE, STORAGE_WARN, TASKS_HOURS, VERBOSE)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --disk-warn PERCENT   A disk of a guest is almost full from this use (default: 90; 97: problem);
                        key DISK_WARN
  --exclude IDS         Guests left out of the overview, by number; key EXCLUDE
  --guests IDS          Only these containers and VMs, by number (101,105,433) or « all »
                        (default); key GUESTS
  -h, --help            show this help message and exit
  --install-timer       Install a systemd timer that runs --notify every 15 minutes, then exit
                        (root)
  --json                Print the overview as JSON (for another program) instead of the table
  --lang LANG           Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --mail-to ADDRESS     With --notify: recipient of the e-mail (default: root, forwarded by
                        Proxmox to the address of root@pam); key MAIL_TO
  --mem-warn PERCENT    Memory of the host or of a guest almost full from this use (default: 90);
                        key MEM_WARN
  --menu                interactive menu of the common operations (dialog if installed; terminal
                        required)
  --metrics-bucket NAME
                        With --metrics-setup: InfluxDB bucket (default: proxmox); key
                        METRICS_BUCKET
  --metrics-id ID       With --metrics-setup: name of the metric server in Proxmox (default: pve-
                        watch-influxdb); key METRICS_ID
  --metrics-org NAME    With --metrics-setup: InfluxDB organization (default: proxmox); key
                        METRICS_ORG
  --metrics-port PORT   With --metrics-setup: port of InfluxDB (default: 8086); key METRICS_PORT
  --metrics-proto PROTO
                        With --metrics-setup: http or https (default: http); key METRICS_PROTO
  --metrics-server HOST
                        With --metrics-setup: address of InfluxDB (an LXC container of the host,
                        for example); key METRICS_SERVER
  --metrics-setup       Send the metrics of Proxmox (host, guests, storages) to InfluxDB, for the
                        graphs of Grafana: creates or updates the metric server (the token is read
                        from METRICS_TOKEN of the configuration, never from the command line),
                        then exit
  --no-config-check     Do not check the common files of /etc/default in the guests (pve-config-
                        sync.py --check); key NO_CONFIG_CHECK
  --no-host-health      Do not run host-perf-audit.py --health (SMART counters, kernel messages);
                        key NO_HOST_HEALTH
  --no-inside           Do not look inside the guests (only what Proxmox knows of them); key
                        NO_INSIDE
  --notify              Send the problems when something is new (system journal, e-mail, Odoo
                        thread); reminder after 24 hours; one message when all is back to normal
  --postfix-ipv4        Make Postfix, the mail server of the host, send over IPv4 only
                        (inet_protocols=ipv4, then a restart), when Gmail refuses its IPv6 mail;
                        shows the commands and asks first. Then exit
  --report-err          Print at the end an error report to copy and paste (program, version,
                        server, failures, warnings)
  --storage-warn PERCENT
                        A storage of Proxmox is almost full from this use (default: 85; 95:
                        problem); key STORAGE_WARN
  --tailscale-renew     Renew the certificate installed by --tailscale-setup when needed (what its
                        daily timer runs), then exit
  --tailscale-setup     For a host reached through Tailscale: give the web interface (port 8006)
                        the certificate of its Tailscale name, without opening any port, and
                        install a daily renewal timer; removes the setup of --acme-setup; shows
                        the commands and asks first. Then exit
  --tasks-hours HOURS   Failed Proxmox tasks of the last HOURS hours (default: 24); key
                        TASKS_HOURS
  --theme N             Color theme: 0 = the colors of the terminal (default); 1 = dark
                        background; 2 = light background; 3 = dark background, high contrast; 4 =
                        light background, high contrast (THEME in the configuration file or in
                        app-default.conf)
  --uninstall-timer     Remove the timer of --install-timer, then exit
  -v, --verbose         Show each command run
  --version             show program's version number and exit
  --yes                 With --acme-setup, --metrics-setup, --postfix-ipv4 or --tailscale-setup:
                        without a question
```
<!-- AIDE:FIN -->
