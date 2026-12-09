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
  * Debian: a fix is kept even when the tracker gives no urgency (many fixes have none). An open issue needs a known urgency: `SEVERITY_MIN` up (`high` by default), and `low` up for the kernel, OpenSSL, OpenSSH, Python, OpenJDK and PHP sources.
  * Ubuntu: every fix newer than the installed version is kept.
  * Kernel: a Debian `linux` package counts only when the running kernel has its version (the host's Proxmox kernel is not in the Debian tracker; NVD covers it under `linux_kernel`). On the containers the kernel is the host's, so their `linux` packages are not reported. On Ubuntu, kernel packages of another ABI and headers are ignored.
  * Each identifier (CVE or Ubuntu notice) is printed with its link.
* **Applications.** BigBlueButton and YunoHost are compared with their latest GitHub release. Odoo (its version is read from `odoo --version`, or from `ODOO_BIN_<VMID>`) and Proxmox (`pveversion`) are reported locally, without a verdict.
* **Services to restart.** An upgrade replaces files that running programs may still use. The program lists the services and processes that still use a replaced file: with `needrestart` when it is installed, otherwise the processes that map a deleted file, with their systemd unit when they have one. Only the services that are running are listed; an inactive one starts with the new file. The program never restarts a service or a machine: plan the restart outside the usage hours.
* **Security upgrades.** With `--apply-security`, the pending security upgrades of the audited machines are installed (`apt-get install --only-upgrade` on the names of the security upgrades only, so no package is newly installed). The machine is then audited again, so the verdict and the score describe the state after the upgrade. The Proxmox host is upgraded only when it is named with `--only 0`, and `--only` limits the audit of the host too. Restarts stay manual. Do not add this option to cron without first checking the first run on a test guest; `--only` and `EXCLUDE` limit the targets.
* **Docker.** When Docker runs on a machine, the images of its running containers are listed. With `DOCKER_SCAN=yes` (default) each image is scanned by **Trivy**, and the report gives the critical and high vulnerabilities of each image, how many have a fix, and the links of the first ones. If Trivy is missing and `TRIVY_INSTALL=yes` (default), it is installed from the official Trivy APT repository (signed key), first on the machines where Docker runs. An image with a fixable critical or high vulnerability counts in the verdict and in the score: the action is to update the image and redeploy the container.
  Trivy's vulnerability database is downloaded once per machine, before the images. When this download fails (no internet access on the machine, for example), the Docker line says so with Trivy's message and the images are not scanned. When the scan of an image fails, Trivy's error message is shown under the image.
  The vulnerabilities of the images are shown in columns, aligned for all the images of a machine: severity, identifier, package, installed version, fixed version, then the NVD publication and modification dates. The Identifier column gives the page of each vulnerability directly: NVD for a CVE, GitHub for a GHSA advisory. The "Fixable vulnerabilities" line counts the APT fixes and, apart, the fixable vulnerabilities of the Docker images.
* **Automatic updates.** Each machine shows whether `unattended-upgrades` is enabled, whether it reboots by itself (`Automatic-Reboot` and its time), the last automatic run and the last APT installation of `/var/log/apt/history.log`. When a reboot is required, the packages listed in `/var/run/reboot-required.pkgs` are shown, with either the planned automatic reboot time or the note that the reboot is manual. The program never reboots a machine.
* **Pending updates.** Every pending APT upgrade is listed under its machine, with its current and new version; security upgrades come first and carry the `[security]` mark.
* **CVE watch.** The NVD database is searched for each keyword of `WATCH_KEYWORDS` (Linux kernel, Odoo, BigBlueButton, YunoHost, Python, OpenJDK, PHP, OpenSSL by default). Only **high** and **critical** CVE published during the last `WINDOW_DAYS` days are kept, and only when they affect software **installed** on an audited machine: the NVD configuration of the CVE (CPE product and version range) must match an installed product and its installed version. Each CVE is shown with its NVD link (`https://nvd.nist.gov/vuln/detail/CVE-...`) and the installed software it affects. The report counts the CVE it dropped as unrelated, and the CVE that NVD has not analysed yet (no configuration), which must be followed by hand.
* **CVE dates.** Each CVE of the report (package vulnerabilities, Docker image examples, watch) is followed by its NVD publication date and last modification date, for example `(published 2026-11-02, modified 2026-12-01)`. A CVE that NVD does not know yet is marked "not in NVD". The dates are kept 7 days in `CACHE_DIR/cve-dates.json`; at most `CVE_DATES_MAX` CVE (300 by default) are asked to NVD per run, the others at the next runs. `CVE_DATES=no` turns these requests off.
* **CVSS score.** Each listed vulnerability (packages, Docker images, watch) shows its CVSS base score out of 10 and its NVD severity (columns "CVSS /10" and "Severity"): 9.0 to 10 critical, 7.0 to 8.9 high, 4.0 to 6.9 medium, below 4 low. The score comes from NVD (CVSS 3.1, else 3.0, else 2), kept with the dates in `CACHE_DIR/cve-dates.json`; for Docker images, Trivy gives it directly. A vulnerability without a known score shows "-".
* **Services to restart.** The services and processes that still use a file replaced by an update are shown as a table: name, service state, process PID.
* **Security score.** Each machine starts at 100 %, and points are removed (capped per line): 5 per pending security upgrade (cap 30), 1 per other pending upgrade (cap 10), 10 per vulnerability that APT can fix (cap 40), 3 per fix published but not yet offered by APT (cap 15), 3 per open high or critical vulnerability without fix (cap 15), 15 per outdated application (cap 15), 5 when a reboot is required (cap 5). The global score is the mean of the audited machines. 100 % means that nothing is to be done. A stopped guest has no score.
  On a terminal, every percentage is coloured by its value: 100 % bold green, 90 to 99 % green, 75 to 89 % yellow, 50 to 74 % red, below 50 % red on reverse video (table, machines, Docker and global score). The CRITICAL and HIGH severities are coloured too.
* **Docker images score.** Each image scanned by Trivy has its score out of 100: -5 per fixable critical vulnerability (at most -50), -1 per fixable high vulnerability (at most -30), -2 per critical vulnerability without fix (at most -20). The Docker score of a machine is the mean of its images; it is shown in the table next to the machine score, with the detail of each image in the machine. The global Docker score is the mean of the machines that have images. The machine score is unchanged: it still takes 5 points per image with a fixable critical or high vulnerability.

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
  --changelog           Affiche la section du journal des versions de ce programme, puis quitte /
                        Show this program's section of the change log, then exit
  -c, --config FILE     Fichier de configuration unique à lire (remplace les deux fichiers de la
                        règle) / Single configuration file to read (replaces the two standard
                        files)
  --config-merge        Réécrit le fichier de configuration d'après la NOUVELLE configuration par
                        défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis
                        quitte / Rewrites the configuration file from the NEW default
                        configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then
                        exits
  --format {text,json}  Format de la sortie sur stdout / Output format on stdout
  -h, --help            Affiche cette aide / Show this help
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
  --offline             Utiliser uniquement le cache, sans téléchargement / Use the cache only,
                        without download
  --only VMID           Limiter l'audit à ce VMID (répétable) / Audit only this VMID (repeatable)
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

Codes de sortie : 0 à jour, 1 mise à jour recommandée, 2 cible injoignable ou usage, 3
configuration invalide. / Exit codes: 0 up to date, 1 update recommended, 2 unreachable target or
usage error, 3 invalid configuration.
```
<!-- AIDE:FIN -->
