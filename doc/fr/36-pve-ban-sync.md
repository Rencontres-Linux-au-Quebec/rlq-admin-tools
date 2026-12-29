# pve-ban-sync.py - bannissements partagés entre les serveurs d'un hôte Proxmox

Une adresse bannie sur un serveur est bannie aussi sur les autres conteneurs LXC et VM de l'**hôte Proxmox**, avec la même échéance.

> **Droits** : root, sur l'hôte Proxmox (rôle `rlq-admin-all`).

## Sommaire

- [Ce que fait le programme](#ce-que-fait-le-programme)
- [Pour commencer](#pour-commencer)
- [Bannir pour vrai](#bannir-pour-vrai)
- [Ce qui n'est jamais partagé](#ce-qui-nest-jamais-partagé)
- [Protéger les webmestres sur tous les serveurs](#protéger-les-webmestres-sur-tous-les-serveurs)
- [Levées](#levées)
- [Configuration](#configuration)
- [Limites](#limites)
- [Toutes les options](#toutes-les-options)

## Ce que fait le programme

À chaque passage, il lit dans chaque invité en marche le journal des bannissements de `nginx-log-audit.sh` et la liste blanche. Un bannissement en vigueur, dont le score a atteint 3/7 sur son serveur d'origine, est envoyé aux serveurs qui ne l'ont pas. Le bannissement y est posé par `nginx-log-audit.sh`, avec le pare-feu de ce serveur (iptables, ufw ou celui de YunoHost).

**Par défaut, c'est un rapport : rien n'est écrit**, ni dans les invités ni sur l'hôte.

## Pour commencer

```bash
sudo pve-ban-sync.py                    # ce qui serait banni ou levé, serveur par serveur
sudo pve-ban-sync.py --install-timer    # le même rapport toutes les 15 minutes
journalctl -u pve-ban-sync.service      # les rapports de la minuterie
```

Avant de bannir pour vrai, remplir la liste blanche de chaque serveur : `sudo pve-config-sync.py --files nginx-tools-white-list.conf`.

## Bannir pour vrai

```bash
sudo pve-ban-sync.py --apply            # affiche les changements, puis demande une confirmation
sudo pve-ban-sync.py --list             # la liste partagée
sudo pve-ban-sync.py --history          # bannissements et levées envoyés, refus
```

Pour que la minuterie bannisse sans question, mettre `APPLY=yes` dans `/etc/default/pve-ban-sync.conf`. Au plus 20 adresses sont envoyées par passage (`MAX_BANS`), les scores les plus élevés d'abord.

Les invités doivent avoir `nginx-log-audit.sh` 2.201 ou plus récent. Un serveur plus ancien partage ses bannissements, mais n'en reçoit aucun.

## Ce qui n'est jamais partagé

- Une adresse de la liste blanche, ou d'un lieu protégé, de **n'importe quel** serveur ou de l'hôte.
- Une adresse d'un CDN (Cloudflare, Akamai, Fastly, Imperva, BunnyCDN).
- Un bannissement sous 3/7, sans score connu, ou fait par exception.

Le serveur qui reçoit l'adresse refait ses propres vérifications (liste blanche, règles `allow` de nginx, CDN, propriétaire du bloc). Les refus sont écrits dans `/var/lib/pve-ban-sync/refusals.tsv` et chaque décision dans `history.tsv`, **avant** le premier bannissement. Si ces fichiers ne peuvent pas être écrits, ou si la liste blanche d'un serveur en marche ne peut pas être lue, aucun bannissement n'est envoyé.

## Protéger les webmestres sur tous les serveurs

Seul le serveur du site Odoo sait qu'une adresse est celle d'un webmestre connecté. Avec `TEAM_FROM`, ce programme envoie ces adresses aux autres invités, dont `nginx-log-audit.sh` ne les bannit alors jamais.

```bash
# dans /etc/default/pve-ban-sync.conf : numéro de l'invité du site Odoo en service
TEAM_FROM=105
```

```bash
sudo pve-ban-sync.py --check            # combien d'adresses seraient envoyées, rien n'est écrit
sudo pve-ban-sync.py --install-timer    # envoi toutes les 15 minutes, même sans APPLY=yes
```

- Seuls les **utilisateurs internes** d'Odoo comptent, pas les membres du portail.
- Aucun nom n'est envoyé : seulement l'adresse et son échéance, dans `/var/lib/nginx-tools/team-addresses.tsv`.
- L'adresse est protégée 14 jours après la dernière activité de la personne (`TEAM_DAYS`), puis oubliée.
- Ce n'est pas la liste blanche : aucun accès n'est donné.
- Si le serveur du site est arrêté ou illisible, aucun bannissement n'est partagé, et la dernière liste reste valable jusqu'à son échéance.
- Une adresse de l'équipe déjà bannie est signalée, avec la commande pour lever le bannissement. Rien n'est levé automatiquement.
- Le serveur du site doit avoir `nginx-log-audit.sh` 2.210 ou plus récent, les autres 2.211.

## Levées

| Levée | Effet |
|---|---|
| à la main, sur n'importe quel serveur (`nginx-log-audit.sh --unban IP`) | levée partout ; l'adresse ne revient que si un serveur la bannit de nouveau |
| par une réévaluation du serveur d'origine | les copies sont levées |
| par une réévaluation d'un autre serveur | gardée pour ce serveur seulement |
| à l'échéance | chaque serveur lève le bannissement lui-même |

Un serveur arrêté ou illisible ne provoque aucune levée.

## Configuration

`/etc/default/pve-ban-sync.conf`, puis `~/.pve-ban-sync.conf`. Clés importantes : `APPLY` (bannir pour vrai), `MAX_BANS` et `MIN_SCORE` (combien, à partir de quel score), `GUESTS` et `EXCLUDE` (où), `TEAM_FROM` (adresses des webmestres).

## Limites

- `TEAM_FROM` ne protège que des bannissements décidés par `nginx-log-audit.sh`. La jail `sshd` de fail2ban, elle, ne lit que la liste blanche.
- Le programme lit le journal, pas le pare-feu : une règle retirée à la main par `iptables` ou `ufw`, sans `nginx-log-audit.sh --unban`, n'est pas vue comme une levée.
- Un serveur compromis pourrait faire bannir ou lever des adresses sur les autres. La liste blanche et `MAX_BANS` limitent cet effet ; `EXCLUDE` retire un serveur du partage.
- Un bannissement sans expiration est posé ailleurs avec la durée habituelle de ce serveur.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : pve-ban-sync.py [--anonymize] [--apply] [--changelog] [--check] [-c FILE] [--config-merge]
                       [--exclude IDS] [--guests IDS] [-h] [--history [DAYS]] [--install-timer]
                       [--lang LANG] [--list] [--max-bans N] [--menu] [--min-score N]
                       [--program FILE] [--report-err] [--team-days N] [--team-from ID]
                       [--theme N] [--uninstall-timer] [-v] [--version] [--yes]

Partage les adresses bannies entre les conteneurs LXC et les VM de l'hôte Proxmox : un
bannissement décidé sur un serveur (score de nginx-log-audit.sh) est appliqué sur les autres avec
son échéance, une levée faite à la main est appliquée partout. Rapport seulement par défaut.

options :
  --anonymize        Anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons)
                     par des pseudonymes stables ; clé ANONYMIZE
  --apply            Envoyer les bannissements et les levées aux invités, après une question ;
                     sans cette option, rapport seulement ; clé APPLY
  --changelog        Afficher le journal des modifications
  --check            Rapport seulement, rien n'est écrit, même avec APPLY=yes dans la
                     configuration (comportement par défaut)
  -c, --config FILE  Fichier de configuration à lire SEUL (sinon : /etc/default/pve-ban-sync.conf,
                     puis le fichier personnel .pve-ban-sync.conf ; clés APPLY, EXCLUDE, GUESTS,
                     LANGUAGE, MAX_BANS, MIN_SCORE, PROGRAM, TEAM_DAYS, TEAM_FROM, VERBOSE)
  --config-merge     Réécrire le fichier de configuration d'après la NOUVELLE configuration par
                     défaut (exemple de la langue actuelle), en gardant les valeurs du fichier lu
                     jusqu'ici ; l'ancien fichier est d'abord copié en FICHIER.bak-AAAAMMJJ-HHMMSS
                     (avec -c : ce fichier seulement). Puis quitter
  --exclude IDS      Invités jamais lus ni modifiés, par numéro : 120,430 ; clé EXCLUDE
  --guests IDS       Les conteneurs et VM, par numéro (101,105,433) ou « all » (défaut : tous les
                     invités en marche) ; clé GUESTS
  -h, --help         affiche cette aide et quitte
  --history [DAYS]   Afficher les bannissements et levées envoyés et les refus des DAYS derniers
                     jours (défaut : 30), puis quitter
  --install-timer    Installer une minuterie systemd toutes les 15 minutes (rapport seulement tant
                     que APPLY=yes n'est pas dans la configuration), puis quitter (root)
  --lang LANG        Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --list             Afficher la liste partagée écrite par le dernier passage avec --apply, puis
                     quitter
  --max-bans N       Au plus N adresses bannies, et N bannissements levés, par passage (défaut :
                     20) ; clé MAX_BANS
  --menu             menu interactif des opérations courantes (dialog si installé ; terminal
                     requis)
  --min-score N      Score à partir duquel un bannissement est partagé (3 à 7, défaut : 3) ; clé
                     MIN_SCORE
  --program FILE     nginx-log-audit.sh dans les invités (défaut : /opt/rlq-admin-tools/nginx-log-
                     audit.sh) ; clé PROGRAM
  --report-err       Afficher à la fin un rapport d'erreurs à copier-coller (programme, version,
                     serveur, échecs, avertissements)
  --team-days N      Avec --team-from : une adresse est protégée N jours après la dernière
                     activité de la personne (1 à 100, défaut : 14) ; clé TEAM_DAYS
  --team-from ID     Numéro de l'invité du site Odoo en service : les adresses de ses utilisateurs
                     internes connectés (webmestres) sont envoyées à chaque passage aux autres
                     invités, qui ne les bannissent jamais ; --check les compte seulement (défaut
                     : aucun) ; clé TEAM_FROM
  --theme N          Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond sombre ;
                     2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond clair, contraste
                     élevé (THEME dans le fichier de configuration ou dans app-default.conf)
  --uninstall-timer  Retirer la minuterie de --install-timer, puis quitter
  -v, --verbose      Afficher chaque commande lancée
  --version          affiche la version et quitte
  --yes              Avec --apply : aucune question (tâches planifiées)
```
<!-- AIDE:FIN -->
