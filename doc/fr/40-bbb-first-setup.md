# Nouveau serveur BigBlueButton

En bref : installer BigBlueButton, cloner la suite, puis lancer **`rlq.sh --first-setup`**. Le programme montre les étapes, puis fait celles qui manquent, avec une question pour chacune.

## Avant

1. BigBlueButton fonctionne déjà (`bbb-install.sh`, puis `bbb-conf --check`). Nos programmes ajoutent des règles aux siennes : ils ont besoin de ses fichiers.
2. Une clé SSH est installée pour votre compte.
3. Vous connaissez votre adresse IP publique : elle va dans la liste blanche, avant tout bannissement automatique.

## Les commandes

```bash
sudo apt-get install -y git
sudo git clone https://github.com/Rencontres-Linux-au-Quebec/rlq-admin-tools.git /opt/rlq-admin-tools
sudo /opt/rlq-admin-tools/rlq.sh --first-setup
```

Une étape déjà faite est sautée : la commande peut être relancée après une interruption, ou pour vérifier. Sans terminal ou sans root, elle montre seulement la liste.

## Ce que fait chaque étape

Les mêmes commandes, à lancer à la main dans cet ordre si vous préférez :

| Étape | Commande (root, dans `/opt/rlq-admin-tools`) | Ce qui reste en place |
|---|---|---|
| 1. PATH et alias | `rlq.sh --install` | `/etc/profile.d/rlq-admin-tools.sh` |
| 2. Complétion | `rlq.sh --install-completions` | `/etc/bash_completion.d/` |
| 3. Configuration | `rlq.sh --config-merge` | `/etc/default/*.conf` |
| 4. Liste blanche | à la main, ou demandée par `--first-setup` | `/etc/default/nginx-tools-white-list.conf` |
| 5. Système | `system-hardening.sh --update` | mises à jour de sécurité, auditd, AIDE, fail2ban, minuterie `system-hardening-notify` |
| 6. nginx | `nginx-hardening.sh --update` | règles de sécurité, prison des sondes, journaux 6 mois, relais de courriel (demandé) |
| 7. CrowdSec | `sync-crowdsec-blocklist.sh`, puis `sync-crowdsec-blocklist.sh --install-cron` | `/etc/cron.d/sync-crowdsec-blocklist`, chaque heure |
| 8. ufw | `sync-crowdsec-blocklist.sh --ufw-hook` | bloc dans `/etc/ufw/after.init` |
| 9. Bannissements échus | `nginx-log-audit.sh --unban-expired --yes --no-prompt` | `/etc/cron.d/nginx-log-audit-expiry`, chaque jour à 4 h 23 |
| 10. Surveillance | `web-monitor.py --install-timer --interval-hours 1` | minuterie `web-monitor`, chaque heure |

Le pare-feu reste `ufw`, celui de BigBlueButton : ne jamais installer `iptables-persistent` sur ce serveur.

## Après, sur ce serveur

```bash
bbb-conf --check
systemctl list-timers web-monitor.timer system-hardening-notify.timer
sudo /opt/rlq-admin-tools/sync-crowdsec-blocklist.sh --status
sudo /opt/rlq-admin-tools/web-monitor.py --dry-run
```

Faire ensuite une réunion d'essai : micro, caméra et partage d'écran. Après chaque `bbb-install.sh`, relancer `nginx-hardening.sh --update` (voir [Mettre à jour BigBlueButton](39-bbb-upgrade.md)).

## Après, sur l'hôte Proxmox

Seulement si le serveur est une machine virtuelle de cet hôte. `NNN` est son numéro.

1. Agent invité, dans la VM : `sudo apt-get install -y qemu-guest-agent`, puis l'activer dans les options de la VM.
2. Compte de collecte, dans la VM, avec la clé publique du compte de l'hôte : `sudo /opt/rlq-admin-tools/system-hardening.sh --update --collect-account NOM --collect-key FICHIER`.
3. Fichiers communs de `/etc/default`, depuis l'hôte : `sudo /opt/rlq-admin-tools/pve-config-sync.py --guests NNN`.
4. Vérifier que la collecte la voit : `sudo /opt/rlq-admin-tools/collect-all-advise.sh`. Si son adresse n'est pas trouvée, écrire `VM_HOST_NNN=ADRESSE` dans `/etc/default/collect-all-advise.conf`.
5. Ajouter la machine à la tâche de sauvegarde de Proxmox.
