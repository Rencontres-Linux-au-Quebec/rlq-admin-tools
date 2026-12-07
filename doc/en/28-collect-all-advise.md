# collect-all-advise.sh - daily report of the programs and logs

Gathers, over a day (or more), the reports of the nginx-tools programs and the useful logs of the team's machines: Odoo and BigBlueButton servers (the Proxmox guests whose name matches `--name`), and, with `--lxc-logs`, the logs of the running LXC containers. The result is a folder of reports, and an optional archive.

- **Anonymised by default**: IP addresses, e-mail addresses and names are replaced by pseudonyms. `--no-anonymize` keeps the real values; reserve it for internal use.
- **SQL injection investigation**: evidence of SQL injection in every running Odoo container is collected by default (`--no-sqli-evidence` leaves it out).
- **Security updates**: checked by default (`--no-security` leaves them out). `--sync`, or the prompt, updates the suite in the guests that are behind.
- **Scheduling**: `--install-timer` installs a daily systemd service and timer (root); `--remove-timer` removes them.

> **Rights**: the collection requires root (for the logs and the containers). For the VMs, `--ssh-user` names the account that has passwordless sudo.

## Contents

- [Getting started](#getting-started)
- [Analysis window](#analysis-window)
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
- `--name REGEX`: only the guests whose name matches (`bbb|odoo` by default).

## Daily scheduling

```bash
sudo collect-all-advise.sh --install-timer   # daily systemd service and timer
sudo collect-all-advise.sh --remove-timer    # removes the timer
```

The program's configuration is read from `/etc/default/collect-all-advise.conf`, then `~/.collect-all-advise.conf` (the last one wins).

## All options

<!-- AIDE:DEBUT -->
```text
Usage : collect-all-advise.sh [OPTION]...

Options (triées par ordre alphabétique) :
  --anonymize                  pseudonymes dans les rapports : adresses IP, courriels et noms (défaut) / pseudonyms in the reports (default)
  --changelog                  journal des modifications de ce programme / change log of this program
  -c, --config FILE            ce fichier de configuration SEUL / this configuration file ONLY
  --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut, en gardant ses valeurs, puis quitte / rewrites the configuration file from the NEW default configuration, keeping its values, then exits
  --days N                     fenêtre d'analyse en jours, de 1 à 366 (défaut 2) / analysis window in days, 1 to 366 (default 2)
  --dest DIR                   dossier des rapports et de l'archive / folder of the reports and of the archive
  -h, --help                   affiche cette aide et quitte / show this help and exit
  --install-timer              installe le service et le minuteur systemd (quotidien, root) / install the systemd service and timer (daily, root)
  --lang fr|en                 langue des messages et des rapports / language of the messages and the reports
  --lxc-logs                   journaux de nos programmes dans TOUS les conteneurs LXC en marche, copiés tels quels / logs of our programs in EVERY running LXC container, copied as they are
  --menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis) / interactive menu of the common operations (dialog if installed; terminal required)
  --name REGEX                 seulement les machines dont le nom correspond (défaut bbb|odoo) / only the guests whose name matches (default bbb|odoo)
  --no-anonymize               garde les vraies adresses, courriels et noms / keep the real addresses, e-mails and names
  --no-archive                 pas d'archive : seulement le dossier / no archive: only the folder
  --no-logs                    pas d'archive des journaux bruts dans /var/lib/collect-all-advise/ / no archive of the raw logs in /var/lib/collect-all-advise/
  --no-lxc-logs                pas de copie des journaux des conteneurs LXC / no copy of the logs of the LXC containers
  --no-security                pas de vérification des mises à jour de sécurité / no check of the security updates
  --no-sqli-evidence           pas de preuves d'injection SQL dans les conteneurs Odoo / no SQL injection evidence in the Odoo containers
  --no-sync                    ne propose pas de mettre à jour la suite dans les invités / never offer to update the suite in the guests
  --program PATH               app-log-live.py sur les machines / app-log-live.py on the guests
  --remove-timer               supprime le minuteur systemd (root) / remove the systemd timer (root)
  --report-err                 rapport d'erreurs à copier-coller à la fin / error report to copy and paste at the end
  --sqli-evidence              preuves d'injection SQL dans CHAQUE conteneur Odoo en marche (défaut) / SQL injection evidence in EVERY running Odoo container (default)
  --sqli-from DATE             début de la fenêtre d'attaque, AAAA-MM-JJ HH:MM:SS, heure locale (défaut : --days) / start of the attack window, local time (default: --days)
  --sqli-to DATE               fin de la fenêtre d'attaque, heure locale (défaut : maintenant) / end of the attack window, local time (default: now)
  --ssh-user USER              compte des VM (sudo sans mot de passe) / account of the VMs (sudo without a password)
  --sync                       met à jour sans question la suite dans les invités en retard / update the suite in the guests that are behind, no question
  --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration) / color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (THEME in the configuration)
  -v, --verbose                affiche chaque étape et chaque commande lancée dans les invités / show each step and each command run in the guests
  --version                    affiche la version et quitte / show the version and exit

Configuration : /etc/default/collect-all-advise.conf, puis ~/.collect-all-advise.conf (le dernier l'emporte).
```
<!-- AIDE:FIN -->
