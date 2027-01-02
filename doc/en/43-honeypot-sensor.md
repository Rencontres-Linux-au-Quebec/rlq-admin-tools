# honeypot-sensor.py - who connects where nobody has any business

Opens trap ports (SSH, web, databases, Odoo, mail) on a virtual machine used for nothing else, and writes the address, the port and the first bytes received. Gives a report and a list of addresses. **It bans nobody.**

> **Rights**: root to install the service and to read the report. The service runs without root and refuses to start as root.

## Contents

- [Prepare the virtual machine](#prepare-the-virtual-machine)
- [Getting started](#getting-started)
- [Choosing the services](#choosing-the-services)
- [Reading the report](#reading-the-report)
- [Sending the lines to a collector](#sending-the-lines-to-a-collector)
- [Configuration](#configuration)
- [Limits](#limits)
- [All the options](#all-the-options)

## Prepare the virtual machine

A real VM, not an LXC container: a container shares the kernel of the host. To do **before** opening the ports:

1. **Network**: dedicated public address, no access to the network of the other servers nor to the interface of the Proxmox host (8006, 22).
2. **Firewall of Proxmox** on the network card of the VM (root of the VM cannot turn it off). Inbound: the ports of the sensor. Outbound: everything refused, except DNS, the updates of Debian, Tailscale and the collector.
3. **Tailscale**: a dedicated tag (e.g. `tag:honeypot`). The access rules let the administrator reach the VM, and let the VM reach the collector only.
4. **The real SSH** on the Tailscale address only, in `/etc/ssh/sshd_config.d/honeypot.conf`:

   ```text
   ListenAddress 100.x.y.z
   PermitRootLogin no
   PasswordAuthentication no
   KbdInteractiveAuthentication no
   ```

   At boot, sshd can start before Tailscale and not find its address. To avoid it: `net.ipv4.ip_nonlocal_bind=1` in `/etc/sysctl.d/60-honeypot.conf`. Keep the console of Proxmox open during the test.
5. **No secret**: no SSH key nor password of another server, no folder shared with the host.

## Getting started

```bash
echo 'LISTEN=203.0.113.5' | sudo tee -a /etc/default/honeypot-sensor.conf   # public address of the VM
sudo honeypot-sensor.py --install-service   # once: listens from now on and at each start
sudo honeypot-sensor.py                     # report of the last day
sudo honeypot-sensor.py --days 7 --list     # one address per line, for another program
```

Without `LISTEN`, the sensor asks for every address, and port 22 is already taken by the real sshd: `--install-service` says so, and the other ports work.

The service has a temporary account of its own (`DynamicUser`), one right only (opening the ports under 1024) and writes only in `/var/lib/honeypot-sensor`. A fixed banner is sent for the services where the server speaks first (SSH, FTP, SMTP...); elsewhere, nothing is answered.

## Choosing the services

```bash
honeypot-sensor.py --services        # every service, its key, its ports, open or not
```

Each service has its key in `/etc/default/honeypot-sensor.conf`: `yes` (usual ports), `no`, or other numbers.

```text
LISTEN_FTP=no
LISTEN_ORACLE=yes
LISTEN_SSH=22,2200
LISTEN_OTHER=7777
```

Open by default, as on our servers: FTP, SSH, SMTP, HTTP, HTTPS, IMAPS, MySQL, TURN, PostgreSQL, XMPP, Redis, Proxmox and Odoo. The others (Windows, Oracle, etc.) are in the file, set to `no`. After a change: `sudo systemctl restart honeypot-sensor`, and open the same port in the firewall of Proxmox.

A file created by version 1.0 does not have these keys (the default services are open all the same): `sudo honeypot-sensor.py --config-merge` adds them. When `PORTS` has a value, only its ports are open.

On the ports 80 and 443, the sensor replaces nginx: it writes the beginning of the request (on 443, encrypted, so unreadable). To keep nginx on the VM: `LISTEN_HTTP=no` and `LISTEN_HTTPS=no`.

## Reading the report

The addresses seen on the most ports come first (in red from two). The addresses that are not public (Tailscale, local network) and those of the common white list (`nginx-tools-white-list.conf`) are gray, and absent from `--list`.

A connection is written only once established: its address cannot be forged. It is not the proof of an attack: search robots (Shodan, Censys) come too. So a ban always goes through the score of [nginx-log-audit.sh](02-nginx-log-audit.md) and the white list of each server.

Exit code: 0; 1 when the sensor is stopped; 2 for an error. `--list`: 0 even when the sensor is stopped.

## Sending the lines to a collector

Each connection is also written in the journal of systemd, as JSON. With rsyslog, in `/etc/rsyslog.d/30-honeypot.conf` (Tailscale address of the collector):

```text
if $programname == "honeypot-sensor" then {
    action(type="omfwd" target="100.x.y.z" port="514" protocol="tcp" queue.type="LinkedList" queue.size="10000" action.resumeRetryCount="-1")
}
```

## Configuration

`/etc/default/honeypot-sensor.conf`, then `~/.honeypot-sensor.conf`. Important keys: `LISTEN` (public address), `LISTEN_...` (services opened). After a change: `systemctl restart honeypot-sensor`. History: `/var/lib/honeypot-sensor/hits-YYYY-MM-DD.jsonl`, kept 90 days (`KEEP_DAYS`).

## Limits

- 500 connections at the same time, 10 per address: beyond, they are written and closed at once.
- 60 lines per address and per hour, then a total per port. One file of 200 MB a day at most.
- The first bytes can hold a password tried by a robot: the history is readable by root only.
- TCP only: the address of a UDP packet can be forged.

## All the options

<!-- AIDE:DEBUT -->
```text
usage: honeypot-sensor.py [--anonymize] [--changelog] [--color WHEN] [-c FILE] [--config-merge]
                          [--days N] [-h] [--install-service] [--json] [--keep-days N]
                          [--lang LANG] [--list] [--listen ADDRESSES] [--menu] [--ports PORTS]
                          [--record] [--report-err] [--services] [--theme N] [--uninstall-service]
                          [-v] [--version]

Writes who connects to ports where nobody has any business (SSH, databases, Odoo, remote desktop)
on a virtual machine used for nothing else, and gives the report and the list of these addresses.
It bans nobody.

options:
  --anonymize          Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                       with stable pseudonyms; key ANONYMIZE
  --changelog          Show the change log
  --color WHEN         Colors: auto = on a terminal only (default); always = in a pipe or a file
                       as well (--color always | less -R); never = none (COLOR in the
                       configuration file or in app-default.conf)
  -c, --config FILE    Configuration file to read ALONE (otherwise: /etc/default/honeypot-
                       sensor.conf, then the personal file .honeypot-sensor.conf; keys COLOR,
                       DAYS, KEEP_DAYS, LANGUAGE, LISTEN, LISTEN_..., PORTS, THEME, VERBOSE)
  --config-merge       Rewrite the configuration file from the NEW default configuration (example
                       of the current language), keeping the values set in the file read until
                       now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                       that file only). Then exit
  --days N             Period of the report in days, 1 to 366 (default: 1); key DAYS
  -h, --help           show this help message and exit
  --install-service    Install and start the service that listens (--record), at each start of the
                       machine too (root)
  --json               Print the report as JSON with every address (for another program), then
                       exit
  --keep-days N        Days of history kept by --record (1 to 3660, default: 90); key KEEP_DAYS
  --lang LANG          Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --list               Print one address per line (address, hits, ports, first and last time),
                       without those of the white list, then exit
  --listen ADDRESSES   Addresses to listen on, separated by commas (default: 0.0.0.0, every IPv4
                       address; better: the public address of the machine); key LISTEN
  --menu               interactive menu of the common operations (dialog if installed; terminal
                       required)
  --ports PORTS        Open these ports ONLY, separated by commas, instead of the services chosen
                       by the LISTEN_... keys; key PORTS
  --record             Listen and write the connections until it is stopped (what the service
                       runs; never as root)
  --report-err         Print at the end an error report to copy and paste (program, version,
                       server, failures, warnings)
  --services           Show every known service, its key, its ports, and whether it is open, then
                       exit
  --theme N            Color theme: 0 = the colors of the terminal (default); 1 = dark background;
                       2 = light background; 3 = dark background, high contrast; 4 = light
                       background, high contrast (THEME in the configuration file or in app-
                       default.conf)
  --uninstall-service  Stop and remove the service; the history is kept (root)
  -v, --verbose        Show each command run
  --version            show program's version number and exit
```
<!-- AIDE:FIN -->
