# collect-all-advise.sh - daily report of the programs and logs

Gathers, over a day (or more), the reports of the nginx-tools programs and the useful logs of the team's machines: Odoo, BigBlueButton and YunoHost servers (the Proxmox guests whose name matches `--name`), and, with `--lxc-logs`, the logs of the running LXC containers. The result is a folder of reports, and an optional archive.

- **Anonymised by default**: IP addresses, e-mail addresses and names are replaced by pseudonyms. `--no-anonymize` keeps the real values; reserve it for internal use.
- **SQL injection investigation**: evidence of SQL injection in every running Odoo container is collected by default (`--no-sqli-evidence` leaves it out).
- **Attack report**: in every guest, `attack-daily-report.py --advise` over `ATTACK_DAYS` days (30 by default) gives the attacks of each day and recommendations, in `attack-advise-STAMP.md` (through the anonymization filter of the guest with `--anonymize`). A guest without this program, or whose version has no `--advise`, is reported without failing the collection: update the suite (`--sync`). `--no-attack-report` to leave it out.
- **Security updates**: checked by default (`--no-security` leaves them out). `--sync`, or the prompt, updates the suite in the guests that are behind.
- **Scheduling**: `--install-timer` installs a daily systemd service and timer (root); `--uninstall-timer` removes them.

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
- `--name REGEX`: only the guests whose name matches (`bbb|odoo|yuno` by default: BigBlueButton, Odoo and YunoHost; `.*` for all).
- `ATTACK_DAYS` (configuration): the period of the attack report, from 1 to 366 days (30 by default), independent of `--days`.

## Daily scheduling

```bash
sudo collect-all-advise.sh --install-timer   # daily systemd service and timer
sudo collect-all-advise.sh --uninstall-timer    # removes the timer
```

The program's configuration is read from `/etc/default/collect-all-advise.conf`, then `~/.collect-all-advise.conf` (the last one wins).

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
  --install-timer              installe le service et le minuteur systemd (quotidien, root)
  --lang fr|en                 langue des messages et des rapports
  --lxc-logs                   journaux de nos programmes dans TOUS les conteneurs LXC en marche, copiés tels quels
  --menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --name REGEX                 seulement les machines dont le nom correspond (défaut bbb|odoo|yuno)
  --no-anonymize               garde les vraies adresses, courriels et noms
  --no-archive                 pas d'archive : seulement le dossier
  --no-attack-report           pas de rapport des attaques dans les invités
  --no-logs                    pas d'archive des journaux bruts dans /var/lib/collect-all-advise/
  --no-lxc-logs                pas de copie des journaux des conteneurs LXC
  --no-security                pas de vérification des mises à jour de sécurité
  --no-sqli-evidence           pas de preuves d'injection SQL dans les conteneurs Odoo
  --no-sync                    ne propose pas de mettre à jour la suite dans les invités
  --program PATH               app-log-live.py sur les machines
  --report-err                 rapport d'erreurs à copier-coller à la fin
  --sqli-evidence              preuves d'injection SQL dans CHAQUE conteneur Odoo en marche (défaut)
  --sqli-from DATE             début de la fenêtre d'attaque, AAAA-MM-JJ HH:MM:SS, heure locale (défaut : --days)
  --sqli-to DATE               fin de la fenêtre d'attaque, heure locale (défaut : maintenant)
  --ssh-user USER              compte des VM (sudo sans mot de passe)
  --sync                       met à jour sans question la suite dans les invités en retard
  --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  --uninstall-timer               supprime le minuteur systemd (root)
  -v, --verbose                affiche chaque étape et chaque commande lancée dans les invités
  --version                    affiche la version et quitte

Configuration : /etc/default/collect-all-advise.conf, puis ~/.collect-all-advise.conf (le dernier l'emporte).
```
<!-- AIDE:FIN -->
