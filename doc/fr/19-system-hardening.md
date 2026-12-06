# system-hardening.sh - correctifs de sécurité, audit et intégrité du système

Durcit le système d'exploitation lui-même, où qu'il tourne : un **hôte Proxmox VE 9** (Debian 13), une **machine virtuelle** (Ubuntu 20.04 et plus, Debian 12 et plus) ou un **conteneur LXC** (Debian 12 et plus). Comme `nginx-hardening.sh`, il **vérifie seulement** par défaut ; `--update` applique les changements.

> **Droits** : un utilisateur ordinaire peut lancer la vérification. `--update` demande root ou le rôle `rlq-upd-linux` (`sudo rlq-role-run linux-update`) ; `--rollback` demande root ou le rôle `rlq-rollback` (`sudo rlq-role-run linux-rollback`).

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Ce qui est mis en place](#ce-qui-est-mis-en-place)
- [Conteneurs LXC et hôte Proxmox](#conteneurs-lxc-et-hôte-proxmox)
- [Options avancées (root ou rôle sudo)](#options-avancées-root-ou-rôle-sudo)
- [Fichiers écrits](#fichiers-écrits)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
system-hardening.sh                    # vérification seulement, ne modifie rien
system-hardening.sh --notify           # le sommaire quotidien, maintenant
system-hardening.sh --help
```

## Ce qui est mis en place

1. **unattended-upgrades** : les correctifs de sécurité de la distribution sont appliqués chaque jour. Rien d'autre n'est mis à jour tout seul. **Pas de redémarrage automatique** (le redémarrage coupe Odoo et les conférences BigBlueButton) : le programme signale quand un redémarrage est en attente. Sur un hôte Proxmox, les paquets de Proxmox se mettent à jour à la main.
2. **auditd** (pas dans un conteneur LXC) : règles étiquetées `rlq-*` pour les parties sensibles : sudoers, `.ssh` de chaque utilisateur, sshd, cron, passwd et shadow, PAM, services, sources des paquets. Pour lire les événements : `ausearch -k rlq-ssh-keys -i`.
3. **AIDE** : contrôle d'intégrité des fichiers. Les dossiers qui changent sans arrêt (journaux, caches, PostgreSQL, Docker, filestore d'Odoo) sont exclus. La base de référence est créée une fois, puis vérifiée chaque jour. Quand les exclusions changent, `--update` la recrée.
4. **Sommaire quotidien par courriel** : `system-hardening-notify.timer` lance `--notify` chaque jour (07 h 30 par défaut). Un courriel n'est envoyé que s'il y a quelque chose à voir, ou chaque jour avec `NOTIFY_ALWAYS=yes`.

Les condensés d'AIDE sont réduits à SHA-512 : pour détecter un fichier modifié, un seul condensé suffit et les autres coûtent du temps de processeur pour rien (clé `AIDE_CHECKSUMS`).

## Conteneurs LXC et hôte Proxmox

Dans un conteneur LXC non privilégié, l'audit du noyau ne peut pas tourner : le noyau appartient à l'hôte. Le programme met alors en place les mises à jour automatiques, AIDE et le sommaire quotidien, et indique que l'audit se fait sur l'hôte. Sur l'**hôte Proxmox**, `--update` écrit aussi des surveillances des fichiers sensibles de chaque conteneur en marche (`AUDIT_WATCH_CONTAINERS=no` pour les laisser de côté). Après le redémarrage d'un conteneur, relancer `--update` sur l'hôte.

## Options avancées (root ou rôle sudo)

```bash
sudo system-hardening.sh --update                   # applique : paquets, configuration, règles, référence d'AIDE, minuteur quotidien
sudo system-hardening.sh --baseline-update          # après des changements voulus : nouvelle référence d'AIDE
sudo system-hardening.sh --rollback                 # retire les fichiers écrits par --update (les paquets restent)
sudo system-hardening.sh --update --sudo-roles      # crée les groupes et les règles sudo des rôles de bénévoles
```

Avec les rôles : `sudo rlq-role-run linux-update`, `sudo rlq-role-run linux-check`, `sudo rlq-role-run linux-rollback`.

## Fichiers écrits

Seulement des fichiers propres au programme, retirés par `--rollback` : `/etc/apt/apt.conf.d/52rlq-unattended-upgrades`, `/etc/audit/rules.d/60-rlq-hardening.rules`, `/etc/aide/aide.conf.d/99_rlq_exclusions`, et le service et le minuteur `system-hardening-notify`. La ligne `Checksums` de `/etc/aide/aide.conf` est modifiée (l'ancienne reste en commentaire). Les paquets (`unattended-upgrades`, `auditd`, `aide`) et la base d'AIDE restent après `--rollback`.

## Toutes les options

{{HELP}}
