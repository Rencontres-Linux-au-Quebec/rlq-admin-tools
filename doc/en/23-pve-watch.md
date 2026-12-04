# pve-watch.py - overview of a Proxmox server and of all its guests

Run it **on the Proxmox host**, as root. One table for the host and every container and VM, then the problems found, worst first, each with the command to look closer.

```bash
pve-watch.py                       # the table and the problems (about 5 seconds per running guest)
pve-watch.py --no-inside           # what Proxmox knows only (a few seconds)
pve-watch.py --install-timer       # every 15 minutes, alerts when something is new
pve-watch.py --alert-history 7     # what appeared or disappeared during the last 7 days
pve-watch.py --json                # the same overview for another program
```

## What is looked at

* **Host**: memory, storages almost full (`STORAGE_WARN`, 85 %), ZFS pools (`zpool status -x`), failed services, Proxmox tasks that failed during the last 24 hours (backups, migrations, starts), age of the last backup of each guest (`BACKUP_MAX_AGE`, 36 hours; `BACKUP_EXCLUDE` for the guests saved another way, such as an Odoo saved by `odoo-backup.sh`), `host-perf-audit.py --health` (SMART counters, kernel messages), metric server.
* **Each guest**: stopped although it starts with the host, memory and disk almost full, restarted recently, locked.
* **Inside each running guest**, read-only (`pct exec`, QEMU guest agent): failed services, **firewall inactive**, fail2ban stopped, restart required, security updates, full file systems, version of the suite in `/opt/rlq-admin-tools` compared with the host, new alerts of `web-monitor.py` and `app-log-live.py` (their `alert-history*.tsv`).
* **Common files of `/etc/default`** missing or incomplete in a guest (`pve-config-sync.py --check`).

## Alerts

With `--notify` (what the timer runs), an alert goes out only when a problem is **new**, a reminder after 24 hours, and one message when everything is back to normal: system journal (`journalctl -t pve-watch`), e-mail to `MAIL_TO` (root by default: Proxmox forwards it to the address of root@pam) and the Odoo thread `CHAT_THREAD` (default `Odoo-Erreurs/Linux`) through `odoo-chat-post.py` when it is configured on the host. Every problem that appears or disappears is kept in `/var/lib/pve-watch/alert-history.tsv` (6 months).

## Graphs: InfluxDB and Grafana

`pve-watch.py` says what is wrong now; the **history** (CPU, memory, disks, network of the host and of each guest over weeks) comes from the metric server built into Proxmox, sent to InfluxDB and drawn by Grafana.

1. Create a Debian container (2 cores, 2 GiB, 20 GiB of disk is enough), install `influxdb2` from the official repository of InfluxData and `grafana` from apt.grafana.com.
2. In the container: `influx setup --org proxmox --bucket proxmox --username admin --retention 90d`, then a token that can only write: `influx auth create --org proxmox --write-bucket BUCKET_ID --description proxmox-write` (`influx bucket list` gives BUCKET_ID), and one that can only read for Grafana (`--read-bucket`).
3. On the host, in `/etc/default/pve-watch.conf` (mode 600): `METRICS_SERVER=address of the container` and `METRICS_TOKEN=the write token`; then `pve-watch.py --metrics-setup`.
4. In Grafana: data source InfluxDB, query language Flux, organization `proxmox`, the read token; then import a "Proxmox VE" dashboard made for InfluxDB 2 from grafana.com/grafana/dashboards.

Configuration: `/etc/default/pve-watch.conf` then `~/.pve-watch.conf`.

{{HELP}}
