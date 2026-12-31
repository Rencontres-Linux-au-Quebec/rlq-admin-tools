# pve-security-audit.py - security and update audit of a Proxmox server

Run it **on the Proxmox host, as root**. It audits the host, every running LXC container and every running KVM virtual machine, then tells you for each machine whether its updates should be scheduled: **MISE À JOUR RECOMMANDÉE** (update recommended) or **SYSTÈMES À JOUR** (systems up to date).

```bash
pve-security-audit.py                  # full audit: report on screen and in REPORT_DIR
pve-security-audit.py --quiet          # for cron: the global verdict and the path of the report
pve-security-audit.py --only 101       # only container 101 (option repeatable)
pve-security-audit.py --format json    # the same result as JSON, for another program
pve-security-audit.py --show-config    # files read and effective configuration
pve-security-audit.py --only 101 --full-upgrade           # container 101 upgraded (full-upgrade), then rebooted
pve-security-audit.py --only 430 --clean                  # disk space of the VM 430: one question before each removal
pve-security-audit.py --only 430 --docker-update          # Docker containers of the VM 430 updated, database saved first
pve-security-audit.py --only 430 --docker-rollback list   # Docker backups of the VM 430
pve-security-audit.py --only 430 --docker-rollback        # rollback of the last Docker update
pve-security-audit.py --only 430 --docker-purge 3         # rollback images: only the 3 most recent versions are kept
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
* **Known vulnerabilities.** Installed packages are compared with the **Debian Security Tracker** (Debian) or the **Ubuntu USN database** (Ubuntu). A fix is reported as `apt upgrade available` when APT already offers a version at least as recent as the fix, or as `fix published, not yet offered by APT` when it does not. An old package that no APT source provides any more (left by an upgrade of the distribution, for example `libicu72` of Debian 12 on Debian 13) will never get its fix: its vulnerabilities are listed apart, "vulnerabilities of old packages, to remove", with the `apt-get -s purge` command that simulates the removal; the program removes nothing. Removed packages whose configuration files remain (`rc` in `dpkg -l`) are not counted. A vulnerability with no fix yet appears in its own list, "open vulnerabilities (no fix)", and is not an action.
  * Debian: a fix is kept even when the tracker gives no urgency (many fixes have none). An open issue needs a known urgency: `SEVERITY_MIN` up (`high` by default), and `low` up for the kernel, OpenSSL, OpenSSH, Python, OpenJDK and PHP sources.
  * Ubuntu: every fix newer than the installed version is kept.
  * Kernel: a Debian `linux` package counts only when the running kernel has its version (the host's Proxmox kernel is not in the Debian tracker; NVD covers it under `linux_kernel`). On the containers the kernel is the host's, so their `linux` packages are not reported. On Ubuntu, kernel packages of another ABI and headers are ignored.
  * Each identifier (CVE or Ubuntu notice) is printed with its link.
* **Applications.** BigBlueButton and YunoHost are compared with their latest GitHub release (3.0.x for BigBlueButton, whose version is read with `bbb-conf --version`). Odoo (its version is read from `odoo --version`, or from `ODOO_BIN_<VMID>`) and Proxmox (`pveversion`) are reported locally, without a verdict.
* **Services to restart.** An upgrade replaces files that running programs may still use. The program lists the services and processes that still use a replaced file, with `needrestart`. When it is missing on a Debian or Ubuntu machine, it is installed (`NEEDRESTART_INSTALL=yes`, default), first set to "list only" mode (`/etc/needrestart/conf.d/50-pve-security-audit.conf`): APT then never restarts a service by itself. An existing `needrestart` is not changed. Without `needrestart`, the processes that map a deleted file are listed, with their systemd unit when they have one. Only the services that are running are listed; an inactive one starts with the new file.
  The "Decision" column says for each line whether the program may restart it. **Never** restarted: the sessions and shells of the users (zsh, bash, sd-pam: log in again), the LXC containers (`lxc-start`, `pve-container@`, `lxcfs`: `pct reboot`), the VMs (`kvm`, `.scope` units: `qm reboot` from the host), `dbus` and `systemd-logind` (reboot of the machine), the processes without systemd service, and the services of `RESTART_EXCLUDE`.
  After the report, on a terminal, the program asks machine by machine: `y` restarts all the services that can be restarted, `n` none, `c` lets you choose their numbers. Each service is restarted one after the other (`systemctl restart`), with its result; the list is then checked again. `qemu-guest-agent` (VM through the agent) or `ssh` (VM through SSH) is restarted last, without waiting, since it carries the command link. The restarts are added at the end of the report and in `REPORT_DIR/pve-security-audit-actions.log`. `--no-restart` (or `RESTART_PROMPT=no`) asks nothing; `--yes` restarts without question (cron); without terminal and without `--yes`, nothing is restarted. The program never reboots a machine.
* **Security upgrades.** With `--apply-security`, the pending security upgrades of the audited machines are installed (`apt-get install --only-upgrade` on the names of the security upgrades only, so no package is newly installed). The machine is then audited again, so the verdict and the score describe the state after the upgrade. The Proxmox host is upgraded only when it is named with `--only 0`, and `--only` limits the audit of the host too. Restarts stay manual. Do not add this option to cron without first checking the first run on a test guest; `--only` and `EXCLUDE` limit the targets.
* **Docker.** When Docker runs on a machine, the images of its running containers are listed. With `DOCKER_SCAN=yes` (default) each image is scanned by **Trivy**, and the report gives the critical and high vulnerabilities of each image, how many have a fix, and the links of the first ones. If Trivy is missing and `TRIVY_INSTALL=yes` (default), it is installed from the official Trivy APT repository (signed key), first on the machines where Docker runs. The vulnerability database is downloaded from the repositories of `TRIVY_DB_REPOSITORIES`, tried in turn (mirror.gcr.io, then ghcr.io, then public.ecr.aws). Before Trivy is installed or run, the free space of /var/tmp and of the Trivy cache is checked: below `TRIVY_MIN_FREE_MB` (1500 by default) the Docker scan is skipped with a warning. An image with a fixable critical or high vulnerability counts in the verdict and in the score: the action is to update the image and redeploy the container.
  Trivy's vulnerability database is downloaded once per machine, before the images. When this download fails (no internet access on the machine, for example), the Docker line says so with Trivy's message and the images are not scanned. When the scan of an image fails, Trivy's error message is shown under the image.
  The vulnerabilities of the images are shown in columns, aligned for all the images of a machine: severity, identifier, package, installed version, fixed version, then the NVD publication and modification dates. The Identifier column gives the page of each vulnerability directly: NVD for a CVE, GitHub for a GHSA advisory. The "Fixable vulnerabilities" line counts the APT fixes and, apart, the fixable vulnerabilities of the Docker images.
* **Tailscale key.** On each machine where Tailscale is installed (the host included), the row "Tailscale key" gives the expiry date of the key, or "no expiry". It is the same value as `tailscale status --json | jq '.Self.KeyExpiry'` (`null`: no expiry); `jq` is not needed, and the other devices of the network are not read. A key that is expired, or expires within 30 days, gives a warning and -5 % on the score.
* **Automatic updates.** Each machine shows whether `unattended-upgrades` is enabled, whether it reboots by itself (`Automatic-Reboot` and its time), the last automatic run and the last APT installation of `/var/log/apt/history.log`. When a reboot is required, the packages listed in `/var/run/reboot-required.pkgs` are shown, with either the planned automatic reboot time or the note that the reboot is manual. The program never reboots a machine.
* **Pending updates.** Every pending APT upgrade is listed under its machine, with its current and new version; security upgrades come first and carry the `[security]` mark.
* **CVE watch.** The NVD database is searched for each keyword of `WATCH_KEYWORDS` (Linux kernel, Odoo, BigBlueButton, YunoHost, Python, OpenJDK, PHP, OpenSSL by default). Only **high** and **critical** CVE published during the last `WINDOW_DAYS` days are kept, and only when they affect software **installed** on an audited machine: the NVD configuration of the CVE (CPE product and version range) must match an installed product and its installed version. Each CVE is shown with its NVD link (`https://nvd.nist.gov/vuln/detail/CVE-...`) and the installed software it affects. The report counts the CVE it dropped as unrelated, and the CVE that NVD has not analysed yet (no configuration), which must be followed by hand.
* **CVE dates.** Each CVE of the report (package vulnerabilities, Docker image examples, watch) is followed by its NVD publication date and last modification date, for example `(published 2026-11-02, modified 2026-12-01)`. A CVE that NVD does not know yet is marked "not in NVD". The dates are kept 7 days in `CACHE_DIR/cve-dates.json`; at most `CVE_DATES_MAX` CVE (300 by default) are asked to NVD per run, the others at the next runs. `CVE_DATES=no` turns these requests off.
* **CVSS score.** Each listed vulnerability (packages, Docker images, watch) shows its CVSS base score out of 10 and its NVD severity (columns "CVSS /10" and "Severity"): 9.0 to 10 critical, 7.0 to 8.9 high, 4.0 to 6.9 medium, below 4 low. The score comes from NVD (CVSS 3.1, else 3.0, else 2), kept with the dates in `CACHE_DIR/cve-dates.json`; for Docker images, Trivy gives it directly. A vulnerability without a known score shows "-".
* **Services to restart.** The services and processes that still use a file replaced by an update are shown as a table: name, service state, process PID and decision (can be restarted, or the reason of the exclusion).
* **Security score.** Each machine starts at 100 %, and points are removed (capped per line): 5 per pending security upgrade (cap 30), 1 per other pending upgrade (cap 10), 10 per vulnerability that APT can fix (cap 40), 3 per vulnerability of an old package or per fix published but not yet offered by APT (cap 15 for both together), 3 per open high or critical vulnerability without fix (cap 15), 15 per outdated application (cap 15), 5 when a reboot is required (cap 5). The global score is the mean of the audited machines. 100 % means that nothing is to be done. A stopped guest has no score.
  On a terminal, every percentage is coloured by its value: 100 % bold green, 90 to 99 % green, 75 to 89 % yellow, 50 to 74 % red, below 50 % red on reverse video (table, machines, Docker and global score). The CRITICAL and HIGH severities are coloured too.
* **Docker images score.** Each image scanned by Trivy has its score out of 100: -5 per fixable critical vulnerability (at most -50), -1 per fixable high vulnerability (at most -30), -2 per critical vulnerability without fix (at most -20), -15 when a container of the image cannot restart (Docker state "Restarting", counted once per image). The Docker score of a machine is the mean of its images; it is shown in the table next to the machine score, with the detail of each image in the machine. The global Docker score is the mean of the machines that have images. The machine score is unchanged: it still takes 5 points per image with a fixable critical or high vulnerability.

## Configuration

Files are read in this order, the last one winning. Command-line options win over all of them.

1. `/etc/default/app-default.conf`: common file, only `LANG` (or `LANGUAGE`) is used by this program.
2. `/etc/default/pve-security-audit.conf`: the system file.
3. `~/.app-default.conf`: the personal common file.
4. `~/.pve-security-audit.conf`: the personal file (`/root/` for root).
5. `-c FILE`: this file **alone**, if you give it.

The program prints the files it reads on the first line of its report ("Configuration lue : ...").

**The important keys, in one or two lines each:**

* `MAIL_TO` (recipient, empty: no e-mail), `EMAIL_POLICY` (`always`, or `issues` to mail only when an update is recommended or a target is unreachable).
* `SEVERITY_MIN` (`high` by default), `WINDOW_DAYS` (90 by default, 1 to 120), `WATCH_KEYWORDS` (comma-separated).
* `APT_REFRESH` (`yes` by default: `apt-get update` before the simulation), `CACHE_TTL_HOURS` (6 by default, for the vulnerability databases and the GitHub and NVD answers).
* `HTML_ODOO` (`no` by default) and `HTML_ODOO_LXC` (container of Odoo): HTML page in Odoo; `ODOO_HTML_GROUP` (empty: found), `ODOO_HTML_KEEP` (60).
* `EXCLUDE` (VMIDs left out of the audit, separated by commas or spaces).
* `NEEDRESTART_INSTALL` (`yes` by default), `RESTART_PROMPT` (`yes`: question after the report), `RESTART_EXCLUDE` (services never restarted, besides the sessions, LXC, VMs and dbus).
* `DOCKER_BACKUP_DIR` (`/var/backups/pve-security-audit/docker` on each machine), `DOCKER_AUTO_ROLLBACK` (`yes`), `DOCKER_HEALTH_WAIT` (120 seconds, 10 to 1800), `DOCKER_PROJECTS` (empty: every project).
* Per guest, with the VMID at the end of the key: `TRANSPORT_<VMID>` (`pct` for containers, `agent` for VMs by default, `ssh`, or `skip`), `SSH_TARGET_<VMID>` (required with `ssh`, e.g. `root@bbb.example.org`), `SSH_KEY_<VMID>`, `SSH_PORT_<VMID>`, `ODOO_BIN_<VMID>` (path of `odoo-bin`; by default the program finds the running `odoo-bin` process, then the `odoo` command).

Secrets are never written in the configuration file. `GITHUB_TOKEN_FILE`, `NVD_API_KEY_FILE` and `SMTP_PASSWORD_FILE` name files that contain the token, the NVD key and the SMTP password. A GitHub token and an NVD key are optional, but they avoid rate limits.

A complete example is in `doc/en/pve-security-audit.conf.example`.

## Free disk space (--clean)

`--clean` offers, machine by machine and without the audit, to empty the APT cache, to remove the unused dependencies, to empty the Docker build cache and to remove the copies of the Trivy database. Each removal is asked first, with its size; what has nothing to free is only reported. A terminal is required, and `--yes` does not replace the answers. The Proxmox host is cleaned only when it is named with `--only 0`.

```bash
pve-security-audit.py --clean               # all the running containers and VMs
pve-security-audit.py --only 430 --clean    # only the VM 430
```

`--clean` never offers to shrink the systemd journals, nor to delete Docker images, recordings or backups.

**Copies of the Trivy database.** The QEMU agent runs the commands without a `HOME` variable. Up to version 1.64, Trivy then put its database in `/var/tmp/trivy` (download) and in `/tmp/trivy` (scans). Since version 1.65, every command uses the same cache, `/root/.cache/trivy`, and the two old folders are removed after the scans (`TRIVY_COPIES_CLEAN=no` keeps them). Nothing is removed while Trivy runs, and the cache in use is never removed.

## Complete upgrade and reboot of a container or VM

`--full-upgrade` completely upgrades the LXC containers and VMs named with `--only`, then reboots them from the host, one machine at a time, in the order given:

```
pve-security-audit.py --only 101 --only 430 --full-upgrade
```

1. A `[y/N]` question for each machine (`--yes` without terminal).
2. Check of the free space of `/` and `/var/cache/apt` in the machine (`FULL_UPGRADE_MIN_FREE_MB`, 1000 MB by default): below it, nothing is changed.
3. `apt-get update`, `apt-get full-upgrade`, then `apt-get --purge autoremove` (`FULL_UPGRADE_AUTOREMOVE=no` to skip it). Modified configuration files are kept. Log in the machine: `/var/log/pve-security-audit/full-upgrade-DATE.log`.
4. `pct reboot VMID` or `qm reboot VMID` from the host, then wait until it is back (`FULL_UPGRADE_WAIT`, 600 s by default): the machine must answer with a new boot identifier. The program shows the old and the new kernel.

The first error stops everything: a machine whose upgrade failed is not rebooted, and the next machines are not touched. The Proxmox host is never rebooted (`--only 0` is refused). Exit codes: 0 done, 2 usage, 4 disk space or machine unreachable, 5 upgrade failed, 6 reboot failed or machine not back.

**Inside an LXC container or a VM** (no `pct` and no `qm`, detection by `systemd-detect-virt`), `--full-upgrade` asks whether to run the complete upgrade of this system (`--only` is ignored), checks the disk space, runs the same commands, then, when a reboot is required (`/var/run/reboot-required`), asks a second question before `systemctl reboot`. It must run as root. With `--yes`, the upgrade runs without a question, but the system is never rebooted without an answer on the terminal.

```
sudo pve-security-audit.py --full-upgrade
```

## Update of the Docker containers

`bbb-install.sh` does not update the Docker images: it only runs `docker compose up -d` again, which keeps the images already there. `--docker-update` does it, for each Docker Compose project of the audited machines (`--only` to choose the machine, `DOCKER_PROJECTS` to choose the projects):

1. **Backup**, in `DOCKER_BACKUP_DIR/<project>/<YYYYMMDD-HHMMSS>/` on the machine (mode 700): the compose files and the `.env`, a `pve-audit-rollback/<project>-<service>:<stamp>` tag on every image in use, a full compressed copy of each running PostgreSQL (`pg_dumpall --clean`), MariaDB or MySQL database, and a `manifest.tsv` file. A database copy is checked by its last line; when a copy fails, the update of the project is cancelled and nothing is changed.
2. **Download** of the new images (`docker compose pull`). When it fails, the containers keep their images.
3. **Redeployment** (`docker compose up -d`), then wait for the containers that were running (at most `DOCKER_HEALTH_WAIT` seconds, 120 by default): each one must run, without `unhealthy` state, twice 15 seconds apart.
4. When a container does not start again, **automatic rollback** (`DOCKER_AUTO_ROLLBACK=yes`, default).

The report says which images changed. An image that does not change is probably pinned to a version in the docker-compose file (for example `postgres:14.6-alpine3.17`): `pull` only downloads the same tag. Change the tag in the file (keeping the same PostgreSQL major version), then run `--docker-update` again.

**Rollback.** `--docker-rollback` puts back the backup of the last update; `--docker-rollback YYYYMMDD-HHMMSS` a given backup; `--docker-rollback list` lists the backups. The current state is saved the same way first (so the rollback itself can be undone), then the images and compose files are put back, the other services stopped, the databases restored, and `up -d` starts everything again (`--pull never`). The data written in the database since the backup is lost: the program asks for confirmation (`--yes` without terminal).

**No image is deleted** (no `docker image prune`): the old images stay under `pve-audit-rollback/*` and the backups stay in `DOCKER_BACKUP_DIR`. Watch the disk space (`docker image ls 'pve-audit-rollback/*'`).

**Clean-up of the old versions.** `--docker-purge N` keeps, for each project, the rollback images of the N most recent versions (N is at least 1) and deletes the `pve-audit-rollback/*` tags of the older ones (`docker rmi` of the tag, never `-f`: an image still used by a container stays). The backups of the databases and compose files are kept. A cleaned version is marked "images deleted" in `--docker-rollback list`, and the rollback to it is refused. The program asks for confirmation (`--yes` without terminal).

The containers outside Docker Compose (for example `bbb-soffice` of BigBlueButton) are only reported. Every operation is written in `REPORT_DIR/pve-security-audit-actions.log`. Ctrl+C asks for confirmation; when the operation is interrupted, the program gives the rollback command.

## Scheduling with cron

The program is designed for a root cron task. `--quiet` prints one line (verdict and report path); the full report is kept in `REPORT_DIR`:

```bash
# every Monday at 6:37 (local time), the report is written to /var/log/pve-security-audit
37 6 * * 1 root /usr/local/sbin/pve-security-audit.py --quiet >> /var/log/pve-security-audit/cron.log 2>&1
```

To receive the report by e-mail, set `MAIL_TO` and `EMAIL_POLICY=issues` so that only the runs that need attention send a message.

## Report in Odoo (--html-odoo)

```bash
pve-security-audit.py --html-odoo --html-odoo-lxc 101     # audit, then HTML page in the LXC container 101
```

`--html-odoo` also writes the result as an HTML page in the LXC container of Odoo, whose number is given by `--html-odoo-lxc N` (or `HTML_ODOO_LXC=N`). The page goes to `/var/lib/pve-security-audit-report/` **of the container**, named `pve-security-audit-HOST-YYYYMMDD-HHMMSS.html`. The module `rlq_update_report` (repository rlq-odoo-addons) shows it in Odoo: menu **RLQ > Update**, for administrators only.

* The page holds the verdict, a table with one row per machine, then the full report in colour, section by section. It loads nothing from the Internet; its only script is the one that decrypts it (see "Password" below).
* The folder belongs to root with the group of the account that runs Odoo (mode 750, files 640): Odoo reads the pages, it cannot change them. The group is found from the process of Odoo; `ODOO_HTML_GROUP` sets it.
* The last `ODOO_HTML_KEEP` pages (60 by default) of each Proxmox host are kept.
* `--html-odoo-lxc N` turns `--html-odoo` on. With `HTML_ODOO=yes` and `HTML_ODOO_LXC=N` in the configuration, every audit (cron included) writes the page.
* When the container is stopped or the copy fails, the report gives a warning; the audit and its exit code do not change.
* The page shows the state at the time of the audit: the services restarted afterwards, after the question, are not in it. The operations without an audit (`--full-upgrade`, `--bbb-update`, `--docker-rollback list`) write no page.

**Password.** The pages are encrypted on the Proxmox host (AES-256-GCM, key derived from the password by PBKDF2-SHA256) and decrypted by the browser. Odoo receives neither the report in clear nor the password: only the date, the host name and the program version stay readable.

* At the first `--html-odoo` on a terminal, the program asks to choose the password (at least 12 characters, with lower case, upper case, digit and special character). `--html-odoo-password` changes it later. **Create it before running the audit from cron**: without a password, the page is not written and the report gives a warning.
* It is kept in `/etc/pve-security-audit/html-odoo.password` on the Proxmox host (key `ODOO_HTML_PASSWORD_FILE`, readable by root only).
* In Odoo, it is asked when the first report is opened, then kept in memory until the tab is reloaded or closed. Odoo must be opened over HTTPS.
* A change of password concerns the next pages only: the pages already written open with the former one.
* Limit: an attacker with full control of Odoo could change the page and capture the password when somebody types it.
* `ODOO_HTML_PROTECT=no` writes pages in clear.

## Reports and cache

* One text report per run in `REPORT_DIR` (`/var/log/pve-security-audit` by default), named `pve-security-audit-AAAAMMJJ-HHMMSS.txt`. `--no-report` writes none, `--report-dir` changes the folder.
* The downloaded databases and the GitHub and NVD answers are kept in `CACHE_DIR` for `CACHE_TTL_HOURS`. `--offline` uses only what is already in the cache.

## Limits to know

* **Proxmox subscription repository.** Without a subscription, `apt-get update` on the host fails with an authorisation error for the `pve-enterprise` repository. The warning appears in the report and the upgrades of Proxmox itself are then incomplete. Use the `pve-no-subscription` repository if you have no subscription.
* **Guest agent.** A VM can only be audited through the QEMU guest agent (`agent`) when the agent is installed and running in it. Otherwise use `TRANSPORT_<VMID>=ssh`.
* **Docker.** Only the images of the **running** containers are scanned, at most 40 per machine. Trivy needs internet access on the machine for its vulnerability database (downloaded on the first run). Image scans take minutes and disk space; the Trivy findings are not cached by this program.
* **NVD and versions.** The NVD match compares versions on their first dotted numbers (`3.5.4-1+deb13u1` is read as `3.5.4`), so a rare numbering scheme may be matched too widely or not at all. A CVE that NVD has not analysed yet has no configuration and is not listed.
* **Debian and dates.** The Debian Security Tracker does not publish a date for each CVE. Its findings are matched on the installed version, so an old vulnerability still open is reported. The window of `WINDOW_DAYS` applies to the NVD watch only.
* **Rate limits.** Without an NVD key, NVD allows few requests per 30 seconds; the program waits between its requests, so a run with many keywords takes longer.
* **First run and CVE dates.** Without an NVD key, one request every 6.5 seconds: 300 CVE take about 30 minutes the first time. With a key (`NVD_API_KEY_FILE`), about 4 minutes. The next runs reuse the cache.
* **QEMU guest agent.** `qm guest exec` receives the timeout of each command (`--timeout`): without it, a long command (Trivy scan, `apt-get update`) was cut after 30 seconds and read as a failure (exit 1). A command still running at the end of the timeout is reported as an error.

## Options

<!-- AIDE:DEBUT -->
```text
Audit de sécurité et de mises à jour : hôte Proxmox, conteneurs LXC, VM KVM / Security and update
audit: Proxmox host, LXC containers, KVM virtual machines

Options:
  --apply-security      Installe les mises à jour de sécurité en attente sur les cibles auditées
                        (apt-get install --only-upgrade) ; l'hôte Proxmox n'est mis à jour que
                        s'il est nommé avec --only 0 ; ne redémarre aucun service ni machine /
                        Install the pending security updates on the audited targets (apt-get
                        install --only-upgrade); the Proxmox host is upgraded only when named with
                        --only 0; restarts no service and no machine
  --apply-updates       Installe toutes les mises à jour en attente qui ne demandent pas de
                        redémarrage de l'hôte (le noyau, ZFS, systemd, dbus, udev, grub et le
                        microcode sont laissés de côté et signalés) ; l'hôte Proxmox n'est mis à
                        jour que s'il est nommé avec --only 0 ; ne redémarre aucun service ni
                        machine / Install all the pending upgrades that need no reboot of the host
                        (the kernel, ZFS, systemd, dbus, udev, grub and the microcode are left out
                        and reported); the Proxmox host is upgraded only when named with --only 0;
                        restarts no service and no machine
  --bbb-update          Mise à jour complète de BigBlueButton d'une VM (--only VMID) : sauvegarde
                        (bases Docker, fichiers compose, /etc/bigbluebutton et /etc/nginx), puis
                        bbb-install.sh avec les valeurs BBB_* de la configuration, puis nginx-
                        hardening.sh --update et bbb-conf --check ; demande confirmation (--yes
                        sans terminal) / Complete BigBlueButton update of one VM (--only VMID):
                        backup (Docker databases, compose files, /etc/bigbluebutton and
                        /etc/nginx), then bbb-install.sh with the BBB_* values of the
                        configuration, then nginx-hardening.sh --update and bbb-conf --check; asks
                        for confirmation (--yes without terminal)
  --changelog           Affiche la section du journal des versions de ce programme, puis quitte /
                        Show this program's section of the change log, then exit
  --clean               Propose de libérer de l'espace disque sur les conteneurs et VM en marche
                        (ou --only VMID), sans faire l'audit : cache APT, dépendances inutilisées,
                        cache de construction Docker, copies de la base Trivy ; une question avant
                        chaque suppression, terminal obligatoire ; l'hôte Proxmox seulement avec
                        --only 0 / Offer to free disk space on the running containers and VMs (or
                        --only VMID), without the audit: APT cache, unused dependencies, Docker
                        build cache, copies of the Trivy database; one question before each
                        removal, terminal required; the Proxmox host only with --only 0
  -c, --config FILE     Fichier de configuration unique à lire (remplace les deux fichiers de la
                        règle) / Single configuration file to read (replaces the two standard
                        files)
  --config-merge        Réécrit le fichier de configuration d'après la NOUVELLE configuration par
                        défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis
                        quitte / Rewrites the configuration file from the NEW default
                        configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then
                        exits
  --docker-purge N      Efface les images de retour arrière (pve-audit-rollback/*) des anciennes
                        versions de chaque projet Docker Compose et garde les N plus récentes (N
                        >= 1) ; les sauvegardes des bases et des fichiers compose sont gardées ;
                        demande confirmation (--yes sans terminal) / Delete the rollback images
                        (pve-audit-rollback/*) of the old versions of each Docker Compose project
                        and keep the N most recent (N >= 1); the backups of the databases and
                        compose files are kept; asks for confirmation (--yes without terminal)
  --docker-rollback [STAMP]
                        Retour arrière des projets Docker Compose vers la sauvegarde STAMP
                        (AAAAMMJJ-HHMMSS ; sans valeur : la dernière mise à jour ; « list » :
                        liste les sauvegardes) : l'état actuel est sauvegardé, puis images,
                        fichiers compose et base de données sont restaurés ; demande confirmation
                        (--yes sans terminal) / Roll the Docker Compose projects back to the
                        backup STAMP (YYYYMMDD-HHMMSS; no value: the last update; "list": list the
                        backups): the current state is saved, then images, compose files and
                        database are restored; asks for confirmation (--yes without terminal)
  --docker-update       Met à jour les conteneurs Docker Compose des cibles (pull puis up -d)
                        après une sauvegarde de leurs bases de données (PostgreSQL, MariaDB,
                        MySQL), de leurs fichiers compose et des images en place ; retour arrière
                        automatique si un conteneur ne repart pas ; aucune image supprimée /
                        Update the Docker Compose containers of the targets (pull then up -d)
                        after a backup of their databases (PostgreSQL, MariaDB, MySQL), of their
                        compose files and of the current images; automatic rollback when a
                        container does not start again; no image deleted
  --format {text,json}  Format de la sortie sur stdout / Output format on stdout
  --full-upgrade        Mise à jour complète (apt-get full-upgrade, puis autoremove) des
                        conteneurs LXC et VM nommés avec --only VMID, puis redémarrage de chacun
                        depuis l'hôte (pct reboot ou qm reboot) et attente de son retour ; une
                        machine à la fois, arrêt à la première erreur ; jamais l'hôte ; vérifie
                        l'espace disque avant ; demande confirmation (--yes sans terminal). Lancé
                        dans un conteneur LXC ou une VM : demande de faire la mise à jour complète
                        de ce système (sans --only), puis propose le redémarrage s'il est demandé
                        / Complete upgrade (apt-get full-upgrade, then autoremove) of the LXC
                        containers and VMs named with --only VMID, then reboot of each from the
                        host (pct reboot or qm reboot) and wait until it is back; one machine at a
                        time, stops at the first error; never the host; checks the disk space
                        first; asks for confirmation (--yes without terminal). Run inside an LXC
                        container or a VM: asks to upgrade this system (no --only), then offers
                        the reboot when one is required
  -h, --help            Affiche cette aide / Show this help
  --html-odoo           Écrit aussi le résultat en page HTML dans le conteneur LXC d'Odoo (--html-
                        odoo-lxc N), dossier /var/lib/pve-security-audit-report : menu RLQ > Mise
                        à jour d'Odoo, module rlq_update_report (clé HTML_ODOO) / Also write the
                        result as an HTML page in the LXC container of Odoo (--html-odoo-lxc N),
                        folder /var/lib/pve-security-audit-report: menu RLQ > Update of Odoo,
                        module rlq_update_report (key HTML_ODOO)
  --html-odoo-lxc N     Numéro (VMID) du conteneur LXC d'Odoo qui reçoit la page ; active --html-
                        odoo (clé HTML_ODOO_LXC) / Number (VMID) of the LXC container of Odoo that
                        receives the page; turns --html-odoo on (key HTML_ODOO_LXC)
  --html-odoo-password  Crée ou change le mot de passe demandé pour ouvrir les pages HTML (--html-
                        odoo), puis quitte ; terminal requis (clé ODOO_HTML_PASSWORD_FILE) / Set
                        or change the password asked to open the HTML pages (--html-odoo), then
                        exit; terminal required (key ODOO_HTML_PASSWORD_FILE)
  --lang, --language LANG
                        Langue des messages : fr, en ou both (--language : ancien nom, toujours
                        accepté) / Message language: fr, en or both (--language: former name,
                        still accepted)
  --menu                Menu interactif des opérations courantes (dialog si installé ; terminal
                        requis) / Interactive menu of the common operations (dialog if installed;
                        terminal required)
  --no-apt-refresh      Ne pas exécuter apt-get update (clé APT_REFRESH) / Do not run apt-get
                        update (key APT_REFRESH)
  --no-email            Ne pas envoyer de courriel / Do not send email
  --no-report           Ne pas écrire de fichier rapport / Do not write a report file
  --no-restart          Ne pas proposer de redémarrer les services (clé RESTART_PROMPT) / Do not
                        offer to restart the services (key RESTART_PROMPT)
  --offline             Utiliser uniquement le cache, sans téléchargement / Use the cache only,
                        without download
  --only VMID           Limiter l'audit à ce VMID (répétable ou liste séparée par des virgules) /
                        Audit only this VMID (repeatable or comma-separated list)
  --quiet               Sortie minimale pour cron : verdict et chemin du rapport / Minimal output
                        for cron: verdict and report path
  --report-dir DIR      Dossier des rapports (clé REPORT_DIR) / Report directory (key REPORT_DIR)
  --report-err          rapport d'erreurs à copier-coller à la fin de l'exécution
                        (apps/_rapport.py) / Error report to copy and paste at the end of the run
                        (apps/_rapport.py)
  --show-config         Affiche les fichiers lus et la configuration effective / Show the files
                        read and the effective configuration
  --theme N             Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond
                        sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond
                        clair, contraste élevé (THEME dans la configuration ou dans app-
                        default.conf) / Color theme: 0 = the colors of the terminal (default); 1 =
                        dark background; 2 = light background; 3 = dark background, high contrast;
                        4 = light background, high contrast (THEME in the configuration or in app-
                        default.conf)
  -v, --verbose         Affiche chaque commande externe lancée et chaque requête web (sur la
                        sortie d'erreur) / Show each external command run and each web request (on
                        the error output)
  --version             Affiche la version / Show the version
  --window-days N       Fenêtre de veille CVE en jours, 1 à 120 (clé WINDOW_DAYS) / CVE watch
                        window in days, 1 to 120 (key WINDOW_DAYS)
  --yes                 Répond oui aux questions : redémarre les services redémarrables, fait le
                        retour arrière Docker et efface les anciennes images Docker (--docker-
                        purge) sans demander (cron) / Answer yes to the questions: restart the
                        services that can be restarted, do the Docker rollback and delete the old
                        Docker images (--docker-purge) without asking (cron)

Codes de sortie : 0 à jour, 1 mise à jour recommandée, 2 cible injoignable ou usage, 3
configuration invalide. / Exit codes: 0 up to date, 1 update recommended, 2 unreachable target or
usage error, 3 invalid configuration.
```
<!-- AIDE:FIN -->
