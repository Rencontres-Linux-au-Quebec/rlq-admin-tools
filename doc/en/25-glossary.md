# Glossary: software, acronyms and terms used

This glossary explains the words you will meet in the documentation. You do not need to remember them all: come back to it when a term stops you. Terms are grouped by theme.

## Table of contents

- [Servers and web](#servers-and-web)
- [Network and addresses](#network-and-addresses)
- [Security and firewall](#security-and-firewall)
- [Linux system and logs](#linux-system-and-logs)
- [Odoo, BigBlueButton and applications](#odoo-bigbluebutton-and-applications)
- [Virtualization and Proxmox](#virtualization-and-proxmox)
- [Development tools](#development-tools)
- [Vocabulary of the programs](#vocabulary-of-the-programs)

## Servers and web

- **NGINX**: web server and reverse proxy. It receives the visits to the site and passes them to Odoo or BigBlueButton. Its access logs are the source of most analysis programs.
- **Reverse proxy**: a server that receives requests in place of the application, then forwards them to it.
- **Access log**: a file with one line per request: time, address, page requested, response code, agent.
- **HTTP response code**: the number of the server's answer. `200` success; `301` and `302` redirection; `403` forbidden; `404` page not found; `429` too many requests; `444` nginx closes the connection without answering; `5xx` server error.
- **HTTP / HTTPS**: the protocol of web pages. HTTPS is the encrypted version.
- **TLS / SSL and certificate**: the encryption behind HTTPS. The certificate proves the identity of the site.
- **Let's Encrypt**: an authority that issues free certificates, renewed automatically.
- **sitemap.xml**: a file listing the public pages of a site; search engines read it.
- **Agent (User-Agent)**: text sent by a browser or robot to say which software it uses. A robot often declares a recognizable name, but an agent can lie.
- **Referer**: the page the visitor came from.
- **Probe**: a request sent to check that a service answers, with no real purpose for a user.

## Network and addresses

- **IP address**: a number that identifies a machine on a network (IPv4, for example `192.0.2.10`, or IPv6).
- **DNS**: the directory that turns a name (for example `example.org`) into an IP address.
- **Reverse DNS**: the name associated with an IP address.
- **CDN (content delivery network)**: a network of relay servers placed in front of a site (Cloudflare, Akamai, Fastly...). The site then sees the address of the relay, not that of the visitor: the programs never ban a CDN address without clear proof.
- **Cloudflare**: a widely used CDN and protection service.
- **RDAP and whois**: services that tell who owns an IP address or a domain.
- **Address block**: a range of addresses assigned to a provider or an organization.
- **GeoIP**: a database that gives the country associated with an IP address.

## Security and firewall

- **Firewall**: rules that allow or block network traffic.
- **iptables**: a command-line tool that configures the firewall of the Linux kernel.
- **ufw**: a simplified interface to iptables, common on Ubuntu and Debian.
- **ipset**: a list of addresses that the firewall can check very quickly; used for example for blocklists.
- **fail2ban**: watches the logs and temporarily bans an address that fails too often.
- **Jail**: a fail2ban rule that watches one specific service (for example nginx SQL injection attempts).
- **Ban / unban**: block an address / unblock it.
- **White list (whitelist)**: addresses that must never be banned (volunteers, internal services).
- **Block list (blocklist)**: a list of addresses to block.
- **CrowdSec**: a community system that shares malicious addresses it observes. `sync-crowdsec-blocklist.sh` applies this list to the firewall.
- **SQL injection**: an attack that slips SQL code into a web request to read or change the database.
- **Score**: the rating given to an address by `nginx-log-audit.sh`; an automatic ban requires a minimum score (threshold 3).
- **SSH**: secure remote connection to the terminal of a server.
- **root**: the administrator account with all rights on the system.
- **sudo**: lets a user run a command as root after proving their identity. A **sudo role** only allows a few precise commands (for example `rlq-role-run.sh ban`).
- **Hardening**: settings that reduce the ways a server can be attacked.
- **AIDE**: an integrity check; it compares files with a reference and reports changes.
- **auditd**: the system audit log; it records changes to sensitive files.
- **Lynis**: an audit tool that gives a hardening index and suggestions.
- **unattended-upgrades**: installs security fixes automatically.

## Linux system and logs

- **Linux**: a free operating system. **Debian** and **Ubuntu** are Linux distributions.
- **Kernel**: the core of Linux, which manages hardware and processes.
- **systemd**: the manager of system services (start, stop, restart).
- **Service**: a program running in the background (nginx, fail2ban, postgresql...).
- **Timer**: starts a service at a fixed time, like `cron`.
- **cron**: a scheduler that runs tasks at fixed times.
- **journalctl**: the tool that reads the systemd journal.
- **Log**: a file where a program writes its events.
- **Log rotation**: regular archiving of logs (`.1`, `.gz` files) so that they do not grow without limit.
- **ERROR, CRITICAL**: severity levels of an error message.
- **Traceback**: the technical detail of an error in a Python program.
- **RAM, disk space, I/O**: resources monitored by the programs.
- **Segfault**: a crash of a program that tries to access memory it is not allowed to use.
- **ZFS**: a file system that checks the integrity of data.
- **SMART**: the self-test of hard disks and SSDs.
- **Email and SMTP**: SMTP is the protocol used to send email. Codes `452`, `503` and `550` mean a temporary failure or a refusal.
- **Script (bash)**: a `.sh` file that groups terminal commands.
- **Dry run**: shows what a program would do, without changing anything.

## Odoo, BigBlueButton and applications

- **Odoo**: management and website software that runs the association's site.
- **Odoo module**: an extension that adds features to Odoo.
- **PostgreSQL**: the database that stores Odoo's data. The programs read it in read-only mode.
- **Filestore**: the folder where Odoo keeps attached files (documents, images).
- **API key**: a secret password that lets a program talk to Odoo. It must never be published.
- **XML-RPC**: the protocol the programs use to talk to Odoo.
- **Discuss channel**: Odoo's internal messaging, used to send alerts.
- **document_page (OCA)**: Odoo's wiki module, maintained by the OCA community.
- **BigBlueButton (BBB)**: free videoconferencing software used for the meetings.
- **YunoHost**: a system that installs and administers free applications on a server.
- **Warmup**: loading Odoo's caches after a restart, so that the first visits are not slow.

## Virtualization and Proxmox

- **Proxmox VE**: a hypervisor that runs virtual machines and containers on one physical server.
- **Host**: the physical server that runs the other machines.
- **VM (virtual machine)**: a complete simulated computer, with its own system.
- **LXC container**: an isolated environment that shares the kernel of the host; lighter than a VM.
- **Guest**: a VM or a container hosted by Proxmox.
- **InfluxDB**: a database that keeps the history of measurements (CPU, memory, disks).
- **Grafana**: a tool that draws dashboards from the measurements.
- **Metrics**: numerical measurements of a system, sent at regular intervals.

## Development tools

- **Git**: a tool that keeps the history of changes of a project.
- **GitHub**: online hosting of Git repositories.
- **Commit**: a recorded change, with a message that describes it.
- **Branch**: an isolated working copy of a project, used to prepare a change.
- **Pull request (PR)**: a request to merge a branch into the main version (`main`), submitted for review. Only a maintainer merges it.
- **CHANGELOG**: the log of changes, one entry per version.
- **Version**: a number that identifies a release, for example `1.11.20261205.220745` (major, minor, date and time).
- **Unit test**: a small automatic check that verifies one precise behaviour.
- **ShellCheck**: a tool that checks bash scripts and reports common mistakes.
- **Translation catalogue (.po)**: a file that links the English text of a program to its French translation.

## Vocabulary of the programs

- **Ban**: stop an address from reaching the server, for a given time or until it is lifted.
- **Alert**: a message sent when a new problem is detected. An alert is only useful if it is handled; the history keeps a record of each one.
- **Pass**: one run of a scheduled check (for example every hour in `web-monitor.py`).
- **Score (daily)**: the daily grade of a server in `linux-scores.py`, computed from the events of the day.
- **Sudo role**: a right limited to a few commands, given to a volunteer (see [Who must be root](15-permissions-and-security.md)).
- **Option**: a setting given to a program on the command line, for example `--days 7`. All options are listed on the page of each program.
