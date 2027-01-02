# Nouveau serveur, ou vérification d'un serveur : `--first-setup`

En bref : installer le logiciel s'il y en a un (BigBlueButton, Odoo, YunoHost ou Proxmox), cloner la suite, puis lancer **`rlq.sh --first-setup`**. La commande fonctionne sur **tout Linux**. Le programme reconnaît le serveur, montre l'état de chaque étape, puis fait celles qui manquent, avec une question pour chacune. Sur un serveur déjà installé, la même commande sert de **vérification**.

## Avant

1. Le logiciel, s'il y en a un, fonctionne déjà (pour BigBlueButton : `bbb-install.sh`, puis `bbb-conf --check`). Nos programmes ajoutent des règles aux siennes : ils ont besoin de ses fichiers.
2. Une clé SSH est installée pour votre compte.
3. Vous connaissez votre adresse IP publique : elle va dans la liste blanche, avant tout bannissement automatique.

## Les commandes

```bash
sudo apt-get install -y git
sudo git clone https://github.com/Rencontres-Linux-au-Quebec/rlq-admin-tools.git /opt/rlq-admin-tools
sudo /opt/rlq-admin-tools/rlq.sh --first-setup
```

Une étape déjà faite est sautée : la commande peut être relancée après une interruption, ou pour vérifier. Sans terminal ou sans root, elle montre seulement la liste.

## Un Linux ordinaire

Sans BigBlueButton, Odoo, YunoHost ni Proxmox, seules les étapes communes sont montrées : mise à jour depuis GitHub, PATH et alias, complétion, configuration, liste blanche, système et services installés. La liste de CrowdSec et le rapport d'attaques sont facultatifs. Si l'un des quatre logiciels est installé plus tard, relancer la commande : ses étapes s'ajoutent.

`system-hardening.sh --update` accepte seulement Debian 12 et plus, Ubuntu 20.04 et plus et Proxmox VE 9, et la liste de CrowdSec demande `apt-get`. Ailleurs (Fedora, Arch, etc.), ces deux étapes sont marquées « non offert sur ce système » : elles ne sont ni demandées ni comptées.

## Vérifier un serveur déjà installé

```bash
sudo /opt/rlq-admin-tools/rlq.sh --first-setup --check
```

Rien n'est demandé, rien n'est modifié. Code de sortie : 0 quand tout est en place, 1 quand il reste quelque chose. Un serveur à la fois, le développement en premier.

| Marque | Sens |
|---|---|
| `[OK]` | en place ; pour une minuterie : installée, démarrée, et son dernier passage n'a pas échoué |
| `[TODO]` | absent : la commande est écrite dessous |
| `[ATTN]` | en place, mais à refaire (programme plus récent que le dernier `--update`, réglages ou fichiers de nginx changés depuis, minuterie arrêtée) ou à lire (échec, alerte trouvée) |
| `[--]` | étape facultative absente, ou non offerte sur ce système : ne compte pas |
| `[?]` | illisible sans root, ou invérifiable maintenant (GitHub ne répond pas) : ne compte pas |

Pour `system-hardening.sh` et `nginx-hardening.sh`, la preuve est la trace laissée par leur dernier `--update` (`/var/lib/nginx-tools/updates/`) : la même que les indicateurs MAJ-SYS et MAJ-NGX d'`app-log-live.py`.

## Ce que fait chaque étape

Les mêmes commandes, à lancer à la main dans cet ordre si vous préférez :

| Étape | Commande (root, dans `/opt/rlq-admin-tools`) | Serveurs | Ce qui reste en place |
|---|---|---|---|
| Mise à jour | `rlq.sh --fetch`, si GitHub a une version plus récente ; `--first-setup` reprend ensuite avec les programmes à jour | tous | le dernier commit de `main` ; le hash est suivi de la date et de l'heure locales du commit, puis du numéro et du titre de la PR (programme et version). Avec des modifications locales, rien n'est lancé : les enregistrer ou les copier d'abord |
| PATH et alias | `rlq.sh --install` | tous | `/etc/profile.d/rlq-admin-tools.sh`, et un bloc dans `/etc/zsh/zshrc` si zsh est installé (zsh ne lit pas `/etc/profile.d`) |
| Complétion | `rlq.sh --install-completions` | tous | `/etc/bash_completion.d/` et `/usr/local/share/zsh/site-functions/` ; `rlq.sh --fetch` en root les garde à jour (ouvrir une nouvelle session) |
| Configuration | `rlq.sh --config-merge` | tous | `/etc/default/*.conf` |
| Liste blanche | à la main, ou demandée par `--first-setup`, qui propose l'adresse de votre session SSH ou, sans SSH ou depuis le réseau local, votre adresse publique (`ifconfig.me`) | tous | `/etc/default/nginx-tools-white-list.conf` |
| Système | `system-hardening.sh --update` | tous | mises à jour de sécurité, auditd, AIDE, fail2ban, minuterie `system-hardening-notify` |
| nginx | `nginx-hardening.sh --update` | BigBlueButton, Odoo, YunoHost | règles de sécurité, prison des sondes, journaux 6 mois, relais de courriel (demandé) |
| CrowdSec | `sync-crowdsec-blocklist.sh`, puis `sync-crowdsec-blocklist.sh --install-cron` | tous (facultatif sur un Linux ordinaire) | `/etc/cron.d/sync-crowdsec-blocklist` |
| ufw | `sync-crowdsec-blocklist.sh --ufw-hook` | BigBlueButton | bloc dans `/etc/ufw/after.init` |
| Bannissements échus | `nginx-log-audit.sh --unban-expired --yes --no-prompt` | BigBlueButton, Odoo, YunoHost | `/etc/cron.d/nginx-log-audit-expiry`, chaque jour à 04:23 |
| Surveillance | `web-monitor.py --install-timer --interval-hours 1` | BigBlueButton, Odoo, YunoHost | minuterie `web-monitor`, toutes les heures |
| Sauvegarde d'Odoo | `odoo-backup.sh --install-timer` | Odoo | minuterie `odoo-backup` ; `[ATTN]` tant que `REMOTE` (copie hors du serveur) n'est pas réglé |
| Préchauffage | `odoo-warmup.py --install-service` | Odoo | `odoo-warmup-NOM.service` |
| Journal en direct | `app-log-live.py --install-service` | BigBlueButton, Odoo, Proxmox, YunoHost | `app-log-live.service` |
| Surveillance de l'hôte | `pve-watch.py --install-timer` | Proxmox | minuterie `pve-watch`, toutes les 15 minutes |
| Collecte quotidienne | `collect-daily-to-send.sh --setup`, puis `collect-daily-to-send.sh --install-timer` | Proxmox | minuterie `collect-daily-to-send` |
| Sauvegarde des machines | dans l'interface de Proxmox | Proxmox | `/etc/pve/jobs.cfg` |
| Services installés | la commande affichée (`--install-timer` ou `--install-service` du programme) | tous | chaque service systemd de la suite a les réglages que son programme écrirait aujourd'hui ; aussi vérifié après `rlq.sh --fetch` |
| Facultatif : rapport d'attaques | `attack-daily-report.py --enable-hourly` | BigBlueButton, Odoo, YunoHost, Linux ordinaire | minuterie `attack-daily-report-hourly` |
| Facultatif : santé de l'hôte | `host-perf-audit.py --install-timer` | Proxmox | minuterie `host-perf-audit-health` |
| Facultatif : bannissements partagés | `pve-ban-sync.py --install-timer` | Proxmox | minuterie `pve-ban-sync`, rapport seulement tant que `APPLY=yes` n'est pas réglé |
| Facultatif : événements de l'hôte | `glances-events.py --install-service` | Proxmox | `glances-events.service` |
| Facultatif : configuration des machines | `pve-config-sync.py --install-timer` | Proxmox | minuterie `pve-config-sync` |
| Facultatif : mise à jour nocturne | `pve-nightly-update.py --install-timer` | Proxmox | minuterie `pve-nightly-update` (mises à jour automatiques) |
| Facultatif : analyse de la collecte | `collect-all-advise.sh --install-timer` | Proxmox | minuterie `collect-all-advise` |
| Facultatif : certificat Tailscale | `pve-watch.py --tailscale-setup` | Proxmox avec Tailscale | minuterie `pve-watch-cert` |
| Facultatif : rapport d'attaques chaque jour | `attack-daily-report.py --enable-daily` | tous | minuterie `attack-daily-report-daily` |
| Facultatif : arrêt propre d'Odoo | `odoo-update-module.sh --install-service` | Odoo | `odoo-wait-low-activity.service` |

Le pare-feu reste celui de chaque serveur : `iptables` pour Odoo, `ufw` pour BigBlueButton, celui de YunoHost pour YunoHost. Ne jamais installer `iptables-persistent` sur BigBlueButton ou YunoHost, ni `ufw` sur Odoo.

La minuterie de `pve-config-sync.py` n'est pas proposée : elle modifierait toutes les machines le même jour, sans passer d'abord par le développement. `pve-watch.py` signale déjà les fichiers communs en retard.

## Après, sur un serveur BigBlueButton

```bash
bbb-conf --check
systemctl list-timers web-monitor.timer system-hardening-notify.timer
sudo /opt/rlq-admin-tools/sync-crowdsec-blocklist.sh --status
sudo /opt/rlq-admin-tools/web-monitor.py --dry-run
```

Faire ensuite une réunion d'essai : micro, caméra et partage d'écran. Après chaque `bbb-install.sh`, vérifier avec `rlq.sh --first-setup --check` (voir [Mettre à jour BigBlueButton](39-bbb-upgrade.md)).

## Après, sur l'hôte Proxmox

Seulement si le serveur est une machine virtuelle de cet hôte. `NNN` est son numéro.

1. Agent invité, dans la VM : `sudo apt-get install -y qemu-guest-agent`, puis l'activer dans les options de la VM.
2. Compte de collecte, dans la VM, avec la clé publique du compte de l'hôte : `sudo /opt/rlq-admin-tools/system-hardening.sh --update --collect-account NOM --collect-key FICHIER`.
3. Fichiers communs de `/etc/default`, depuis l'hôte : `sudo /opt/rlq-admin-tools/pve-config-sync.py --guests NNN`.
4. Vérifier que la collecte la voit : `sudo /opt/rlq-admin-tools/collect-all-advise.sh`. Si son adresse n'est pas trouvée, écrire `VM_HOST_NNN=ADRESSE` dans `/etc/default/collect-all-advise.conf`.
5. Ajouter la machine à la tâche de sauvegarde de Proxmox.
