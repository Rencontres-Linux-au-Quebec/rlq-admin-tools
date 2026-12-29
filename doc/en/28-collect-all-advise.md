# collect-all-advise.sh - daily report of the programs and logs

Gathers, over a day (or more), the reports of the nginx-tools programs and the useful logs of the team's machines: Odoo, BigBlueButton and YunoHost servers (the Proxmox guests whose name matches `--name`), and, with `--lxc-logs`, the logs of the running LXC containers. The result is a folder of reports, and an optional archive.

- **Anonymised by default**: IP addresses, e-mail addresses and names are replaced by pseudonyms. `--no-anonymize` keeps the real values; reserve it for internal use.
- **SQL injection investigation**: evidence of SQL injection in every running Odoo container is collected by default (`--no-sqli-evidence` leaves it out). With `--sqli-from` or `--sqli-to`, the window is written in the name of the archives (`collect-all-advise.HOST.YYYY-MM-DD.SQLI_2026-10-21_00-00-00__2026-10-30_00-00-00.tar.xz`); each verdict line also has its window (`fenetre=`).
- **Attack report**: in every guest, `attack-daily-report.py --advise` over `ATTACK_DAYS` days (30 by default) gives the attacks of each day and recommendations, in `attack-advise-STAMP.md` (through the anonymization filter of the guest with `--anonymize`). A guest without this program, or whose version has no `--advise`, is reported without failing the collection: update the suite (`--sync`). `--no-attack-report` to leave it out.
- **Security updates**: checked by default (`--no-security` leaves them out). The guests whose suite is behind are listed with the command to run in each one (`rlq.sh --fetch`), development first: nothing is copied. `--sync` copies the suite of the host to them.
- **Scheduling**: `--install-timer` installs a daily systemd service and timer (root); `--uninstall-timer` removes them.

> **Rights**: the collection requires root (for the logs and the containers). For the VMs, `--ssh-user` names the account that has passwordless sudo.

## Contents

- [Getting started](#getting-started)
- [Analysis window](#analysis-window)
- [Verdict of the SQL injection evidence](#verdict-of-the-sql-injection-evidence)
- [Logs of the virtual machines and system state](#logs-of-the-virtual-machines-and-system-state)
- [Log summary in Odoo (--html-odoo)](#log-summary-in-odoo---html-odoo)
- [Copy of the archives away from the host (--offsite-copy)](#copy-of-the-archives-away-from-the-host---offsite-copy)
- [Daily scheduling](#daily-scheduling)
- [All options](#all-options)

## Getting started

```bash
sudo collect-all-advise.sh --days 1 --dest /srv/rapports        # one day, into /srv/rapports
sudo collect-all-advise.sh --days 2 --no-archive --dest /tmp/r  # the folder only, no archive
sudo collect-all-advise.sh --help                               # all options
```

## Analysis window

- `--days N`: the window, from 1 to 366 days (2 by default).
- `--sqli-from` and `--sqli-to`: the attack window for the SQL evidence, in local time (by default, the `--days` window up to now).
- `--name REGEX`: only the guests whose name matches (`bbb|odoo|yuno` by default: BigBlueButton, Odoo and YunoHost; `.*` for all).
- `ATTACK_DAYS` (configuration): the period of the attack report, from 1 to 366 days (30 by default), independent of `--days`.

## Verdict of the SQL injection evidence

For each running Odoo container, the collection gathers the Odoo journal (`odoo-journal.txt`), the injection requests of the nginx logs (`nginx-injections.txt`), the output of `odoo-sql-maint.sh` (`odoo-sql-maint.txt`), the stops of the service and the git history, in the archive `*.sqli-evidence.tar.xz` (root only). It draws a verdict per container from them: `verdict.txt` in the archive, and one line per container appended to `HOST.AAAA-MM-JJ.sqli-verdict.txt` (one file per host and per day).

An **injection request** is an nginx line of the window whose request contains `UNION SELECT`, `information_schema`, `pg_sleep`, `sleep(`, `benchmark(`, `waitfor delay`, `extractvalue(`, `updatexml(` or ` OR 1=1` (variable `SQLI_MOTIF` of the program).

The verdict is `REEL` as soon as one criterion is above 0, otherwise `AUCUN`. It is `NON_VERIFIE` when `odoo-sql-maint.sh` failed (exit code other than 0, for example without `~/.pgpass`) and no criterion holds.

| Criterion | What is counted | Counted apart (not in the verdict) |
|---|---|---|
| 1 (a) `CRITERE1A` | a row of `xss-persistence` (accounts, server actions, scheduled actions, API keys, views) holding a script pattern (`<script`, `onerror`, `javascript:`, `<iframe`...), created or modified in the window while Odoo was running | `CRITERE1A_ARRET`: modified only while Odoo was stopped (update with `-u`), plus `SQLI_RESTART_MARGIN` seconds |
| 1 (b) `CRITERE1B` | an account created in the window whose e-mail domain appears in no account created before the window, **and** created less than one hour before or after an injection request | `CRITERE1B_UNCORRELATED`: ordinary registrations, far from any injection request. `CRITERE1B_UNVERIFIED=1`: not computed, the window starts more than 90 days ago (`odoo-sql-maint.sh` lists only the accounts of the last 90 days) |
| 2 `CRITERE2` | a PostgreSQL error of a malformed query in the Odoo journal (`syntax error at or near`, `unterminated quoted string`, `invalid input syntax`, `UndefinedColumn`, `ProgrammingError`...) less than 2 minutes from an injection request; a line whose time cannot be read is counted | `CRITERE2_UNCORRELATED`: the same error far from the injection requests (module updated with a missing column). `CRITERE2_TRACEBACKS`: every Python traceback, for information |
| 3 `CRITERE3` | an injection request answered with a 5xx, or with a 200 whose size is unlike every other 200 answer of the same path (gap of more than 64 bytes and 2 %) | `CRITERE3_STABLE`: 200 answers of the same size as other answers of the same path: the page ignores the parameter and only repeats the URL. `CRITERE3_200`: every 200 answer |

`REQUETES` gives the number of injection requests of the window, `ARRETS_ODOO` the number of stops of the Odoo service.

Limits:

- Criteria 1 (b) and 2 only see the attacks of which at least one request matches `SQLI_MOTIF`. An attack that escapes it is seen only by criterion 1 (a).
- The nginx logs hold neither the content of the answers nor their duration: a blind injection (`pg_sleep`) or an extraction that does not change the size of the page leaves no evidence in these logs. A counted 200 remains a suspicion to check in `nginx-injections.txt`.
- A long window (`--days 120`) mixes months of logs: prefer a window of a few days around the attack (`--sqli-from`, `--sqli-to`).
- With `--sqli-from` or `--sqli-to`, the period goes to `odoo-sql-maint.sh` (1.17 or newer in the container): every view of the period is read, without the limit of 200. The verdict adds, without counting them in a criterion, `vues=` (views created or modified in the period), `vues_script=` (numbers of those that hold a script, to read) and `vues_script_autres=` (views with a script, from no module, modified at another time). `-`: not checked. The archive of the reports holds `script-views.txt`: the number, dates, name and excerpt of these views, without any account and with the e-mail addresses masked.

## Logs of the virtual machines and system state

- `--vm-logs` (default) copies the logs of **every running VM** whose name matches `--name` (`.*` for all), through `ssh` (`SSH_USER`, sudo without a password), into `/var/lib/collect-all-advise/HOST.YYYY-MM-DD.vm-logs.tar.xz`. Only the files written in the last `VM_LOG_DAYS` days (30) are taken. `VM_HOST_<VMID>` and `VM_PORT_<VMID>` give the address and the port when the guest agent is not enough. A VM that cannot be reached is reported with its cause; the collection goes on.
- `SECURITY_LOG_PATHS` adds, for the LXC containers and the VMs, what tells an intrusion: fail2ban, SSH logins, sudo, installed packages, auditd, AIDE and the ban history. It is a key of its own: a configuration written before version 1.45 keeps its `LXC_LOG_PATHS` and still gets these logs.
- `SNAPSHOT=yes` adds a folder `snapshot/` per machine and for the host: firewall, fail2ban, ports, processes (without their arguments), accounts and fingerprints of the SSH keys, journals of SSH, sudo and the application for the period, SSH settings in force (`sshd -T`), boots of the machine (`journalctl --list-boots`) and addresses (`ip -br addr`, `tailscale ip`). Read-only. `app-accounts.txt` (1.60): for each Odoo database, number of internal, portal, administrator and inactive accounts, number (`id` in Odoo), name and date of creation of each internal account, and accounts created in the last 7 days; for BigBlueButton, the accounts of Greenlight. Never a login or an e-mail, even in a name (`***`). `docker-logs.txt` (1.61): last 50 lines of each Docker container in trouble (restarting, unhealthy or stopped with an error), secrets and e-mails masked.
- These archives are **not anonymised**: root only, and the account that ran sudo.

## Log summary in Odoo (--html-odoo)

```bash
sudo collect-all-advise.sh --html-odoo-password              # once: password of the pages
sudo collect-all-advise.sh --days 7 --html-odoo-lxc 105      # collection, then the HTML page in the container 105
```

The page answers three questions: were there attacks, did one succeed, and was enough information kept to tell? It ends with the list of what to collect. It is written in `/var/lib/collect-all-advise-report/` of the container of Odoo; the module `rlq_update_report` (repository rlq-odoo-addons, 18.0.1.2.0 or later) shows it in **RLQ > Log summary**.

- **Password**: the one of `pve-security-audit.py --html-odoo-password` (file `ODOO_HTML_PASSWORD_FILE`, root only). Changing it with one program changes it for both. The page is encrypted on the host and decrypted by the browser, over HTTPS. Without a password it is not written.
- `HTML_ODOO=yes` and `HTML_ODOO_LXC=N` in the configuration write the page at every collection, timer included.
- Only the archives of the current collection are read. The attack families are those of `attack-daily-report.py`.
- "No sign of success" describes the data received, it is no proof of absence.
- **Administration access**: each successful SSH login has its own row (account, address, method, first and last time) with its network: Tailscale VPN (100.64.0.0/10), local network, one of our servers (the collection itself) or Internet outside the VPN. An SSH login or a use of the Proxmox web interface (port 8006) outside the VPN is a risk to fix.
- **SSH settings**: `PermitRootLogin no`, `PubkeyAuthentication yes`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no` are expected; any other value is reported with the file `/etc/ssh/sshd_config.d/00-rlq-hardening.conf` that fixes it.
- **Overview**: total of the attacks, SSH logins (successful, failed, cut before any login), restarts of the application and of the machine. Each table header explains itself when the pointer rests on it.
- **Problems of our tools**: SQL queries in error and failing monitoring tools come with their times, the faulty query (STATEMENT line), the version that fixes them when it is known, and the commands to run.

To read older archives again, without Odoo:

```bash
python3 -I /opt/rlq-admin-tools/apps/_log_summary.py --lang en --from "2026-12-12 00:00:00" --to "2026-12-19 10:00:00" \
    --lxc-logs HOST.2026-12-19.lxc-logs.tar.xz --evidence HOST.2026-12-19.sqli-evidence.tar.xz --output summary.html
```

## Copy of the archives away from the host (--offsite-copy)

An intruder who became root on the Proxmox host could erase the local logs. `--offsite-copy` (or `OFFSITE_COPY=yes`) copies after each collection the archives of `/var/lib/collect-all-advise/` to another host, for instance Proxmox9 through Tailscale. The key of the copy is restricted there to `rrsync -wo -no-del -no-overwrite`: it can add files, never read, replace nor delete them.

The key works only from the Tailscale address of this host (`from=`, added by `--offsite-setup`). The daily copy refuses an unknown or changed host key (`StrictHostKeyChecking=yes`): only `--offsite-setup`, run by hand, records the key of the other host on the first connection. The private key must be mode 600.

```bash
sudo collect-all-advise.sh --offsite-setup --offsite-target rlqarchive@100.x.y.z   # creates the key, prints the commands for the other host
# on the other host, as root: the printed commands (account rlqarchive, folder, authorized_keys line, daily ZFS snapshot)
sudo collect-all-advise.sh --offsite-setup --offsite-target rlqarchive@100.x.y.z   # tests the connection and copies a first time
```

Then `OFFSITE_TARGET=rlqarchive@100.x.y.z` and `OFFSITE_COPY=yes` in `/etc/default/collect-all-advise.conf`. The daily ZFS snapshot of the other host protects even against a mistake of rrsync.

## Daily scheduling

```bash
sudo collect-all-advise.sh --install-timer   # daily systemd service and timer
sudo collect-all-advise.sh --uninstall-timer    # removes the timer
```

The program's configuration is read from `/etc/default/collect-all-advise.conf`, then `~/.collect-all-advise.conf` (the last one wins). The language is also read in `app-default.conf`: see [Reading order](00-overview.md#reading-order-of-the-configuration).

## All options

<!-- AIDE:DEBUT -->
```text
Usage : collect-all-advise.sh [OPTION]...

Options (triées par ordre alphabétique) :
  --anonymize                  pseudonymes dans les rapports : adresses IP, courriels et noms (défaut)
  --attack-report              rapport des attaques avec recommandations dans chaque invité (défaut)
  --changelog                  journal des modifications de ce programme
  -c, --config FILE            ce fichier de configuration SEUL
  --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut, en gardant ses valeurs, puis quitte
  --days N                     fenêtre d'analyse en jours, de 1 à 366 (défaut 2)
  --dest DIR                   dossier des rapports et de l'archive
  -h, --help                   affiche cette aide et quitte
  --html-odoo                  sommaire des journaux (attaques, données manquantes, conseils) en page HTML dans Odoo : menu RLQ > Sommaire des logs
  --html-odoo-lxc N            numéro du conteneur LXC d'Odoo qui reçoit la page ; active --html-odoo
  --html-odoo-password         crée ou change le mot de passe des pages, commun à pve-security-audit.py, puis quitte
  --install-timer              installe le service et le minuteur systemd (quotidien, root)
  --lang fr|en                 langue des messages et des rapports
  --log-days N                 seulement les fichiers de journaux des invités écrits dans les N derniers jours, de 1 à 366
  --lxc-logs                   journaux de nos programmes dans TOUS les conteneurs LXC en marche, copiés tels quels
  --menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --name REGEX                 seulement les machines dont le nom correspond (défaut bbb|odoo|yuno)
  --no-anonymize               garde les vraies adresses, courriels et noms
  --no-archive                 pas d'archive : seulement le dossier
  --no-attack-report           pas de rapport des attaques dans les invités
  --no-logs                    pas d'archive des journaux bruts dans /var/lib/collect-all-advise/
  --no-lxc-logs                pas de copie des journaux des conteneurs LXC
  --no-offsite-copy            pas de copie des archives vers l'autre hôte
  --no-security                pas de vérification des mises à jour de sécurité
  --no-snapshot                pas d'état du système (pare-feu, ports, comptes, SSH, sudo) des machines et de l'hôte
  --no-sqli-evidence           pas de preuves d'injection SQL dans les conteneurs Odoo
  --no-sync                    ne vérifie pas si la suite est en retard dans les invités
  --no-vm-logs                 pas de copie des journaux des machines virtuelles
  --offsite-copy               copie les archives vers OFFSITE_TARGET, en ajout seulement (rrsync)
  --offsite-setup              crée la clé de la copie, dit quoi faire sur l'autre hôte, teste la connexion, puis quitte
  --offsite-target USER@HOST   l'autre hôte de la copie, par exemple rlqarchive@proxmox9
  --program PATH               app-log-live.py sur les machines
  --report-err                 rapport d'erreurs à copier-coller à la fin
  --sqli-evidence              preuves d'injection SQL dans CHAQUE conteneur Odoo en marche (défaut)
  --sqli-from DATE             début de la fenêtre d'attaque, AAAA-MM-JJ HH:MM:SS, heure locale (défaut : --days)
  --sqli-to DATE               fin de la fenêtre d'attaque, heure locale (défaut : maintenant)
  --ssh-user USER              compte des VM (sudo sans mot de passe)
  --sync                       copie la suite dans les invités en retard, sans question (défaut : affiche seulement les commandes)
  --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  --uninstall-timer               supprime le minuteur systemd (root)
  -v, --verbose                affiche chaque étape et chaque commande lancée dans les invités
  --version                    affiche la version et quitte
  --vm-logs                    journaux des machines virtuelles en marche (--name), copiés tels quels par ssh (défaut)

Configuration : /etc/default/collect-all-advise.conf, puis ~/.collect-all-advise.conf (le dernier l'emporte).
```
<!-- AIDE:FIN -->
