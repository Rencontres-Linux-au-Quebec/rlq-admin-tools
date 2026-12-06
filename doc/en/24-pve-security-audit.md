# pve-security-audit.py - security and update audit of a Proxmox server

Run it **on the Proxmox host, as root**. It audits the host, every running LXC container and every running KVM virtual machine, then tells you for each machine whether its updates should be scheduled: **MISE À JOUR RECOMMANDÉE** (update recommended) or **SYSTÈMES À JOUR** (systems up to date).

```bash
pve-security-audit.py                  # full audit: report on screen and in REPORT_DIR
pve-security-audit.py --quiet          # for cron: the global verdict and the path of the report
pve-security-audit.py --only 101       # only container 101 (option repeatable)
pve-security-audit.py --format json    # the same result as JSON, for another program
pve-security-audit.py --show-config    # files read and effective configuration
```

## Verdict

Each machine gets its own verdict. It is **MISE À JOUR RECOMMANDÉE** when at least one of these is true:

* security upgrades are waiting in APT (the repository suite contains `security`);
* a fix is offered by APT right now (`apt upgrade` would install it). A fix published upstream that APT does not offer yet is listed apart, as information, and is not an action;
* BigBlueButton or YunoHost is older than the latest release published on GitHub.

Otherwise the machine is **SYSTÈMES À JOUR**. The global verdict is update recommended as soon as one machine needs it.

| Exit code | Meaning |
|---|---|
| 0 | every audited machine is up to date |
| 1 | at least one update is recommended |
| 2 | at least one target is unreachable (or a command-line usage error) |
| 3 | invalid configuration |

## What is audited

* **Targets.** The host (local), every **running** LXC container (`pct list`, then `pct exec`), every **running** KVM virtual machine (`qm list`, then `qm guest exec` through the QEMU guest agent, or SSH when the VM is configured for it). A stopped guest is listed as "not audited": it is not an error.
* **System.** Distribution and codename from `/etc/os-release` (Debian trixie or bookworm, Ubuntu jammy...), running kernel, and whether a reboot is required.
* **APT.** `apt-get update` (unless `APT_REFRESH=no`), then a simulation of `apt-get upgrade`: the number of pending upgrades, and how many of them are security upgrades.
* **Known vulnerabilities.** Installed packages are compared with the **Debian Security Tracker** (Debian) or the **Ubuntu USN database** (Ubuntu). A fix is reported as `apt upgrade available` when APT already offers a version at least as recent as the fix, or as `fix published, not yet offered by APT` when it does not. A vulnerability with no fix yet appears in its own list, "open vulnerabilities (no fix)", and is not an action.
  * Debian: only the urgencies from `SEVERITY_MIN` up (`high` by default). The kernel, OpenSSL, OpenSSH, Python, OpenJDK and PHP sources are always kept.
  * Ubuntu: every fix newer than the installed version is kept.
* **Applications.** BigBlueButton and YunoHost are compared with their latest GitHub release. Odoo (its version is read from `odoo --version`, or from `ODOO_BIN_<VMID>`) and Proxmox (`pveversion`) are reported locally, without a verdict.
* **CVE watch.** The NVD database is searched for each keyword of `WATCH_KEYWORDS` (Linux kernel, Odoo, BigBlueButton, YunoHost, Python, OpenJDK, PHP, OpenSSL by default). Only **high** and **critical** CVE published during the last `WINDOW_DAYS` days are kept.

## Configuration

Files are read in this order, the last one winning. Command-line options win over all of them.

1. `/etc/default/app-default.conf`: common file, only `LANGUAGE` is used by this program.
2. `/etc/default/pve-security-audit.conf`: the system file.
3. `~/.pve-security-audit.conf`: the personal file (`/root/` for root).
4. `-c FILE`: this file **alone**, if you give it.

The program prints the files it reads on the first line of its report ("Configuration lue : ...").

**The important keys, in one or two lines each:**

* `MAIL_TO` (recipient, empty: no e-mail), `EMAIL_POLICY` (`always`, or `issues` to mail only when an update is recommended or a target is unreachable).
* `SEVERITY_MIN` (`high` by default), `WINDOW_DAYS` (90 by default, 1 to 120), `WATCH_KEYWORDS` (comma-separated).
* `APT_REFRESH` (`yes` by default: `apt-get update` before the simulation), `CACHE_TTL_HOURS` (6 by default, for the vulnerability databases and the GitHub and NVD answers).
* `EXCLUDE` (VMIDs left out of the audit, separated by commas or spaces).
* Per guest, with the VMID at the end of the key: `TRANSPORT_<VMID>` (`pct` for containers, `agent` for VMs by default, `ssh`, or `skip`), `SSH_TARGET_<VMID>` (required with `ssh`, e.g. `root@bbb.example.org`), `SSH_KEY_<VMID>`, `SSH_PORT_<VMID>`, `ODOO_BIN_<VMID>` (path of `odoo-bin`; by default the program finds the running `odoo-bin` process, then the `odoo` command).

Secrets are never written in the configuration file. `GITHUB_TOKEN_FILE`, `NVD_API_KEY_FILE` and `SMTP_PASSWORD_FILE` name files that contain the token, the NVD key and the SMTP password. A GitHub token and an NVD key are optional, but they avoid rate limits.

A complete example is in `doc/en/pve-security-audit.conf.example`.

## Scheduling with cron

The program is designed for a root cron task. `--quiet` prints one line (verdict and report path); the full report is kept in `REPORT_DIR`:

```bash
# every Monday at 6:37 (local time), the report is written to /var/log/pve-security-audit
37 6 * * 1 root /usr/local/sbin/pve-security-audit.py --quiet >> /var/log/pve-security-audit/cron.log 2>&1
```

To receive the report by e-mail, set `MAIL_TO` and `EMAIL_POLICY=issues` so that only the runs that need attention send a message.

## Reports and cache

* One text report per run in `REPORT_DIR` (`/var/log/pve-security-audit` by default), named `pve-security-audit-AAAAMMJJ-HHMMSS.txt`. `--no-report` writes none, `--report-dir` changes the folder.
* The downloaded databases and the GitHub and NVD answers are kept in `CACHE_DIR` for `CACHE_TTL_HOURS`. `--offline` uses only what is already in the cache.

## Limits to know

* **Proxmox subscription repository.** Without a subscription, `apt-get update` on the host fails with an authorisation error for the `pve-enterprise` repository. The warning appears in the report and the upgrades of Proxmox itself are then incomplete. Use the `pve-no-subscription` repository if you have no subscription.
* **Guest agent.** A VM can only be audited through the QEMU guest agent (`agent`) when the agent is installed and running in it. Otherwise use `TRANSPORT_<VMID>=ssh`.
* **Debian and dates.** The Debian Security Tracker does not publish a date for each CVE. Its findings are matched on the installed version, so an old vulnerability still open is reported. The window of `WINDOW_DAYS` applies to the NVD watch only.
* **Rate limits.** Without an NVD key, NVD allows few requests per 30 seconds; the program waits between its requests, so a run with many keywords takes longer.

## Options

{{HELP}}
