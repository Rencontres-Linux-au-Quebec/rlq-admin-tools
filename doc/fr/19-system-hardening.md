# system-hardening.sh - correctifs de sécurité, audit et intégrité du système

Durcit le système d'exploitation lui-même, où qu'il tourne : un **hôte Proxmox VE 9** (Debian 13), une **machine virtuelle** (Ubuntu 20.04 et plus, Debian 12 et plus) ou un **conteneur LXC** (Debian 12 et plus). [Fedora et RHEL](#fedora-et-rhel) : depuis la version 1.41. Comme `nginx-hardening.sh`, il **vérifie seulement** par défaut ; `--update` applique les changements.

> **Droits** : un utilisateur ordinaire peut lancer la vérification. `--update` demande root ou le rôle `rlq-upd-linux` (`sudo rlq-role-run.sh linux-update`) ; `--rollback` demande root ou le rôle `rlq-rollback` (`sudo rlq-role-run.sh linux-rollback`).

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Ce qui est mis en place](#ce-qui-est-mis-en-place)
- [Conteneurs LXC et hôte Proxmox](#conteneurs-lxc-et-hôte-proxmox)
- [Fedora et RHEL](#fedora-et-rhel)
- [Options avancées (root ou rôle sudo)](#options-avancées-root-ou-rôle-sudo)
- [Fichiers écrits](#fichiers-écrits)
- [Guide par profil](#guide-par-profil)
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
   - **Courriel de root** (1.38, étape 4 bis) : cron, chkrootkit ou apt écrivent à `root`, une boîte que personne ne lit. Sur un hôte Proxmox, `--update` donne l'adresse `MAIL_TO` de la suite (ou `ROOT_MAIL_TO`) à `root@pam`, seulement si elle est vide. Ailleurs, le sommaire quotidien reprend les nouveaux messages de cette boîte ; si Postfix refuse son propre nom, `--update` l'ajoute à `mydestination`. YunoHost les distribue déjà.

Les condensés d'AIDE sont réduits à SHA-512 : pour détecter un fichier modifié, un seul condensé suffit et les autres coûtent du temps de processeur pour rien (clé `AIDE_CHECKSUMS`).

### Rapport du jour et nouvelle référence (1.30)

AIDE compare toujours avec sa référence : un même changement revient donc chaque jour, parmi des dizaines de milliers de lignes. Après chaque contrôle quotidien, `--integrity-refresh` (lancé par une suite de `dailyaidecheck.service`, ou par `/etc/cron.daily` sans cette minuterie) fait deux choses :

1. **Rapport du jour** : seulement ce qui est nouveau depuis le contrôle précédent. Les fichiers système (`/etc`, `/usr`, `/boot`, `/root`...) sont triés : expliqués par une mise à jour (contenu identique à celui du paquet), non vérifiables (retirés ou régénérés pendant une mise à jour), ou **à vérifier**. Le lire : `sudo system-hardening.sh --integrity-report`.
2. **Nouvelle référence**, seulement si des paquets ont été mis à jour depuis la référence : la base que ce contrôle vient d'écrire est mise en place, sans relire les fichiers. Une mise à jour du matin est donc prise en compte la nuit suivante, après avoir été montrée une fois.

Avant d'accepter, la liste complète est gardée 180 jours dans `/var/lib/system-hardening/aide-accepted-DATE.txt`, et l'ancienne base sous le nom `.previous`. Un fichier à vérifier est accepté lui aussi : il ne reviendra pas le lendemain, donc le lire le jour même. `AIDE_REBASE_AFTER_UPDATE=no` garde la référence.

## Conteneurs LXC et hôte Proxmox

Dans un conteneur LXC non privilégié, l'audit du noyau ne peut pas tourner : le noyau appartient à l'hôte. Le programme met alors en place les mises à jour automatiques, AIDE et le sommaire quotidien, et indique que l'audit se fait sur l'hôte. Sur l'**hôte Proxmox**, `--update` écrit aussi des surveillances des fichiers sensibles de chaque conteneur en marche (`AUDIT_WATCH_CONTAINERS=no` pour les laisser de côté). Après le redémarrage d'un conteneur, relancer `--update` sur l'hôte.

> **Attention** : `--collect-account` donne au compte de collecte un `sudo` sans mot de passe (`NOPASSWD: ALL`). Son seul verrou est la clé SSH de ce compte : qui détient cette clé obtient root sans mot de passe sur la VM. Ne donner cette clé qu'à la collecte de `collect-all-advise.sh`, la protéger comme un accès root et la retirer dès que la collecte n'est plus nécessaire.

## Fedora et RHEL

Depuis la version 1.41, `--update` accepte **Fedora 42 et plus**, et **RHEL, Rocky, AlmaLinux, CentOS Stream et Oracle Linux 9 et plus**. Pas les systèmes en lecture seule (Silverblue).

> **À essayer d'abord sur une machine de test**, avec un instantané et un accès à la console : cette partie n'a été vérifiée que sur des systèmes simulés.

| Étape | Ce qui change par rapport à Debian |
|---|---|
| Correctifs de sécurité | `dnf-automatic` (`/etc/dnf/automatic.conf`, copie gardée pour `--rollback`) |
| auditd | Fedora désactive l'audit par défaut (règle `task,never`) : le programme le réactive ; redémarrer ensuite |
| AIDE | Exclusions dans un bloc à la fin de `/etc/aide.conf` ; contrôle quotidien par `rlq-aide-check.timer` vers 04 h 15 |
| Pare-feu | Machine virtuelle ou physique : **jamais modifié**, seulement vérifié. Conteneur : `firewalld`, ports SSH, 80 et 443 ouverts avant son démarrage, arrêté si l'un d'eux reste fermé |
| fail2ban | Conteneur seulement ; jail `sshd` activée. Sur RHEL, activer EPEL d'abord |
| `--ipv6-drop`, `--ipv6-accept` | Non offerts : `firewalld` filtre déjà IPv6 |

Essai conseillé :

```bash
sudo system-hardening.sh --check       # l'état avant
sudo system-hardening.sh --update      # AIDE lit tous les fichiers : 5 à 30 minutes
sudo system-hardening.sh --check
sudo systemctl start rlq-aide-check.service ; journalctl -u rlq-aide-check -n 30
sudo system-hardening.sh --rollback    # revient en arrière (les paquets restent)
```

## Services à l'écoute sur le réseau (1.24)

L'étape 9 affiche les ports qui écoutent hors de la machine. Deux cas sont signalés :

- **rpcbind** (port 111) ne sert qu'à NFS. Sans montage, export ni stockage NFS, `--update` propose de l'arrêter (`--disable-services rpcbind`, ou `DISABLE_SERVICES=rpcbind`).
- **PCP** (`dstat`, ports 4330 et 44321 à 44323) accepte les autres machines par défaut, pour la surveillance à distance. `--update` propose de le limiter à la machine locale (`--pcp-local`, ou `PCP_LOCAL=yes`) : `dstat` continue de fonctionner. `pmproxy`, qui ne sert qu'aux autres machines et aux pages web, est alors arrêté et désactivé (1.33) ; sur un hôte Proxmox, il échouait en boucle (`pmproxy won't die!`) à cause des `pmproxy` des conteneurs. Pour le garder : `systemctl enable --now pmproxy`, les `--update` suivants n'y touchent plus.

`--disable-services` accepte d'autres services, séparés par des virgules, mais refuse ceux dont le serveur a besoin (SSH, nginx, PostgreSQL, Odoo, BigBlueButton, fail2ban, systemd...). `--rollback` réactive les services et retire le réglage de PCP.

## Glances sur l'hôte Proxmox (1.32)

Seulement sur un hôte Proxmox où Glances est installé. `--update` installe l'enregistrement de ses événements ([glances-events.py](38-glances-events.md)), repris dans le fichier quotidien, puis arrête et désactive le service `glances` de Debian, qui n'enregistre rien. La commande `glances` fonctionne comme avant.

Le service `glances` reste en marche si l'enregistrement ne démarre pas, ou si vous l'avez modifié (serveur web, écoute sur le réseau). `GLANCES_EVENTS=no` laisse tout en place. `--rollback` remet le service de Debian et retire l'enregistrement ; l'historique est gardé.

## Vos appareils Tailscale jamais bannis (1.26)

Sur une machine qui a l'interface `tailscale0`, `--update` ajoute à la liste blanche `/etc/default/nginx-tools-white-list.conf` l'adresse de chaque appareil qui a le même propriétaire que cette machine (`tailscale status`), une par ligne, jamais la plage entière `100.64.0.0/10`. Un appareil partagé, étiqueté ou d'une autre personne est affiché, et vous l'ajoutez vous-même si vous lui faites confiance.

Le propriétaire est le compte utilisé pour connecter l'appareil à Tailscale. Un serveur étiqueté (`tag:...`) n'en a plus : écrire alors votre compte dans `TAILSCALE_OWNER` (1.29), par exemple `TAILSCALE_OWNER=nom@exemple.com`. Le nom seul, sans `@`, est accepté s'il désigne un seul compte du réseau. Les appareils des autres comptes ne sont jamais ajoutés.

Sans nginx (hôte Proxmox), `--update` donne aussi toute la liste blanche à fail2ban (`ignoreip`) et débannit ses adresses. Avec nginx, `nginx-hardening.sh --update` s'en charge.

La liste blanche ouvre aussi les sites DEV et LAB à ces appareils. Un appareil perdu ou retiré de Tailscale est à effacer de la liste à la main. `TAILSCALE_WHITE_LIST=no` pour ne rien ajouter.

## Tailscale de chaque conteneur et machine virtuelle (1.28)

L'étape 11 vérifie Tailscale sur la machine et, lancée en root sur l'hôte Proxmox, dans chaque conteneur et machine virtuelle en marche (`pct exec`, agent QEMU). Elle ne change rien.

- **`[ÉCHEC]`** : service arrêté, machine pas connectée ou pas approuvée, clé expirée.
- **`[ATTN]`** : pas de démarrage avec la machine, clé qui expire dans 30 jours ou moins, connexions entrantes refusées (`shields-up`), routes acceptées ou annoncées, trafic qui sort par une autre machine, avertissements de Tailscale.
- **`[INFO]`** : étiquettes, SSH de Tailscale, machines sans Tailscale ou arrêtées.

`TAILSCALE_GUESTS=102,105` nomme les machines qui doivent l'avoir : son absence devient un `[ATTN]`, avec les commandes d'installation.

**Avant d'inviter des bénévoles** : le pare-feu de la machine laisse passer tout ce qui arrive par Tailscale. Seules les règles d'accès de Tailscale décident qui joint quel port, et la règle de départ permet tout à tous. Le programme ne peut pas les lire. Donner une étiquette à chaque serveur, un groupe aux bénévoles, puis remplacer la règle de départ, par exemple :

```json
{
  "groups": {"group:admins": ["admin@example.com"], "group:odoo": ["alice@example.com"]},
  "tagOwners": {"tag:odoo-dev": ["group:admins"]},
  "grants": [
    {"src": ["group:admins"], "dst": ["*"], "ip": ["*"]},
    {"src": ["group:odoo"], "dst": ["tag:odoo-dev"], "ip": ["tcp:22", "tcp:443"]}
  ]
}
```

Mettre le vrai port SSH du serveur à la place de 22. Un serveur étiqueté n'a plus de propriétaire : l'étape 10 ne peut alors plus reconnaître vos appareils, à écrire vous-même dans la liste blanche.

## Anciennes clés SSH (1.34)

Une clé recopiée d'un ancien serveur, ou gardée après la perte d'un ordinateur, ouvre encore un compte. L'étape 13 lit les fichiers `authorized_keys` de tous les comptes de la machine (root, `/home`, et ceux dont le dossier est ailleurs, comme `odoo` ou `postgres`), et signale les clés révoquées, en double, trop faibles, ou qui sont une copie de la clé de la machine elle-même.

```bash
sudo ./system-hardening.sh --clean-ssh-keys
```

Cette commande liste chaque clé avec sa dernière connexion, puis pose une question pour chaque ancienne clé. Rien n'est retiré sans réponse `o`. « Aucune connexion » porte seulement sur la période gardée par le journal, affichée en premier : une clé de secours peut n'avoir jamais servi.

Pour retirer une clé de plusieurs serveurs, l'inscrire dans `/etc/default/system-hardening.conf` de chacun : `--update` la retire sans question.

```text
SSH_KEYS_REVOKED=SHA256:empreinte compte@ancien-serveur
```

Jamais retirées : la dernière clé d'un compte, celles du compte de collecte, et, sur un hôte Proxmox, la clé `root` de la machine et celles des noeuds de sa grappe, que Proxmox VE écrit lui-même. Une copie du fichier est gardée dans `/var/lib/system-hardening/ssh-keys`. `--rollback` ne remet pas une clé retirée.

### Clés ajoutées (1.35)

Le premier `--update` garde la liste des clés présentes : c'est la référence (`/var/lib/system-hardening/ssh-keys-known.txt`). Ensuite, une clé absente de cette liste est signalée à chaque passage, avec sa dernière utilisation, jusqu'à ce que quelqu'un la reconnaisse avec `--clean-ssh-keys`. `--update` ne l'accepte jamais de lui-même. Une clé connue ajoutée à un autre compte est aussi une clé ajoutée. Relire la liste avant le premier `--update` : tout ce qui est présent à ce moment devient la référence.

## Réputation des adresses du serveur (1.45)

```bash
system-hardening.sh --dns-block-check 192.0.2.10,192.0.2.11
```

Demande à Spamhaus ZEN et à Barracuda si ces adresses IPv4 sont listées. Rien n'est modifié ni banni. Code de retour 1 si une adresse est listée.

Chaque liste est d'abord testée : `127.0.0.2` doit être listée et `127.0.0.1` ne doit pas l'être (RFC 5782). Sinon, la liste ne donne aucun verdict. Un résolveur qui bloque la liste, une panne ou un délai dépassé ne sont donc jamais affichés comme « non listée ».

Spamhaus refuse les résolveurs publics, et certains hébergeurs bloquent ces listes. Solution : un résolveur local (`apt install unbound`), puis `DNS_BLOCK_RESOLVER=127.0.0.1` dans la configuration. Barracuda peut demander d'inscrire l'adresse du résolveur sur son site. SORBS n'existe plus depuis juin 2024.

## Options avancées (root ou rôle sudo)

```bash
sudo system-hardening.sh --update                   # applique : paquets, configuration, règles, référence d'AIDE, minuteur quotidien
sudo system-hardening.sh --baseline-update          # après des changements voulus : nouvelle référence d'AIDE
sudo system-hardening.sh --rollback                 # retire les fichiers écrits par --update (les paquets restent)
sudo system-hardening.sh --update --sudo-roles      # crée les groupes et les règles sudo des rôles de bénévoles
```

Avec les rôles : `sudo rlq-role-run.sh linux-update`, `sudo rlq-role-run.sh linux-check`, `sudo rlq-role-run.sh linux-rollback`.

## Fichiers écrits

Seulement des fichiers propres au programme, retirés par `--rollback` : `/etc/apt/apt.conf.d/52rlq-unattended-upgrades`, `/etc/audit/rules.d/60-rlq-hardening.rules`, `/etc/aide/aide.conf.d/99_rlq_exclusions`, et le service et le minuteur `system-hardening-notify`. La ligne `Checksums` de `/etc/aide/aide.conf` est modifiée (l'ancienne reste en commentaire). Les paquets (`unattended-upgrades`, `auditd`, `aide`) et la base d'AIDE restent après `--rollback`.

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : vérifier que le système lui-même (et non nginx ou Odoo) est à jour et bien configuré. Le sommaire quotidien par courriel vous donne l'essentiel sans rien lancer.

**Pas à pas** :

1. Vérifier l'état, sans rien modifier :
   ```bash
   system-hardening.sh
   ```
2. Recevoir ou relire le sommaire du jour :
   ```bash
   system-hardening.sh --notify
   ```
3. Si le programme signale un **redémarrage en attente**, prévenez l'administrateur. Ne redémarrez jamais vous-même un serveur en service.

**Ce qu'il ne fait jamais seul** : redémarrer le serveur. Les correctifs de sécurité s'installent chaque jour, mais un redémarrage coupe Odoo et les conférences BigBlueButton : il est toujours décidé par un humain.

### Administrateur Odoo (root ou rôles `rlq-upd-linux` et `rlq-rollback`)

**Appliquer les réglages** :

```bash
sudo system-hardening.sh --update        # paquets, configuration, règles d'audit, référence AIDE, minuteur quotidien
```

Rôle équivalent : `sudo rlq-role-run.sh linux-update`.

**Après un changement voulu** (nouveau logiciel, nouvelle configuration) : mettre la référence de contrôle à jour, sinon chaque changement sera signalé comme une anomalie.

```bash
sudo system-hardening.sh --baseline-update
```

**Revenir en arrière** : `sudo system-hardening.sh --rollback` retire les fichiers écrits par `--update`. Les paquets installés restent. Rôle équivalent : `sudo rlq-role-run.sh linux-rollback`.

**Créer les rôles de bénévoles** (une seule fois) : `sudo system-hardening.sh --update --sudo-roles`. Cela crée les groupes et les règles sudo, sans donner de droits supplémentaires à personne tant qu'un compte n'est pas ajouté à un groupe.

**Cas particuliers** :

- Dans un conteneur LXC non privilégié, l'audit du noyau ne peut pas tourner : il se fait sur l'hôte. Les mises à jour automatiques, AIDE et le sommaire restent actifs.
- Sur l'hôte Proxmox, `--update` surveille aussi les fichiers sensibles de chaque conteneur en marche. Après le redémarrage d'un conteneur, relancez `--update` sur l'hôte.
- Pour les journaux d'audit d'une personne précise : `ausearch -k rlq-ssh-keys -i` (clés SSH).

## Toutes les options

<!-- AIDE:DEBUT -->
```text
Usage : system-hardening.sh [OPTION]...
Durcissement du système : correctifs de sécurité automatiques (unattended-upgrades), audit (auditd), intégrité des fichiers (AIDE).
Sans --update, vérifie seulement et ne modifie rien. Hôte Proxmox VE 9, VM Ubuntu 20.04+ ou Debian 12+, conteneur LXC Debian 12+, Fedora 42+, RHEL et dérivés 9+.

Options (par ordre alphabétique) :
  --baseline-update    accepte les fichiers actuels comme nouvelle référence d'AIDE (après des changements voulus)
  --changelog          journal des modifications de ce programme
  --check              vérification seulement (par défaut)
  --clean-ssh-keys     liste les clés SSH des comptes avec leur dernière connexion, puis demande, pour chaque ancienne clé, s'il faut la retirer (root, dans un terminal)
  --collect-account NAME compte de collecte (collect-all-advise.sh) sur une VM : clé seulement, sudo sans mot de passe ; avec --collect-key
  --collect-key FILE   fichier de la clé publique de ce compte (une ligne : ssh-ed25519 AAAA... commentaire)
  --color WHEN         couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR)
  -c, --config FILE    ce fichier de configuration SEUL (défaut : /etc/default/system-hardening.conf, puis ~/.system-hardening.conf)
  --config-merge       réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte
  --disable-services NAMES avec --update : arrête et désactive ces services inutilisés, séparés par des virgules (ex. rpcbind) ; --rollback les réactive
  -h, --help           affiche cette aide et quitte
  --integrity-refresh  après le contrôle quotidien d'AIDE (utilisé par sa minuterie) : garde le rapport, puis nouvelle référence si des paquets ont été mis à jour
  --integrity-report   ce qui est nouveau depuis le contrôle précédent d'AIDE, et les changements qu'aucune mise à jour de paquet n'explique
  --ipv6-accept        ouvre le trafic IPv6 entrant (politique INPUT ACCEPT) et retire les règles de --ipv6-drop
  --ipv6-drop          bloque le trafic IPv6 entrant (politique INPUT DROP) ; lo, les réponses, ICMPv6, tailscale0 et SSH restent ouverts
  --lang LANG          langue des messages : fr ou en
  --menu               menu des opérations courantes (dialog s'il est installé)
  --notify             sommaire quotidien : affiché, et envoyé par courriel s'il y a quelque chose à voir (utilisé par le minuteur)
  --pcp-local          avec --update : PCP (pmcd, pmproxy, pmlogger) n'écoute que sur cette machine ; dstat continue de fonctionner
  --report-err         rapport d'erreurs à copier-coller à la fin
  --rollback           retire les fichiers écrits par --update (les paquets restent installés)
  --sudo-admins NAMES  comptes avec root complet (--sudo-roles), séparés par des virgules ; remplace SUDO_ADMINS de la configuration ; vide : aucun
  --sudo-roles         rôles sudo des bénévoles (rlq-logs, rlq-ban, ...) : vérifie ; avec --update, installe les groupes et /etc/sudoers.d/rlq-* (mot de passe gardé 10 min ; SUDO_ADMINS : root complet, SUDO_ADMIN_MINUTES)
  --theme N            thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  --update             applique : paquets, configuration, règles d'audit, référence d'AIDE, minuteur quotidien, pare-feu du conteneur, fail2ban (root)
  -v, --verbose        affiche chaque commande système
  --version            affiche la version et quitte
  --yes                avec --update : confirme --ipv6-drop / --ipv6-accept et le pare-feu du conteneur sans question

Configuration (clés, une par ligne ; modèle : doc/en/system-hardening.conf.example) :
  LANGUAGE=auto
  VERBOSE=no
  UNATTENDED_UPGRADES=yes
  AUTOMATIC_REBOOT=no
  AUTOMATIC_REBOOT_TIME=03:30
  AUDITD=yes
  AUDIT_WATCH_CONTAINERS=yes
  AIDE=yes
  AIDE_CHECKSUMS=sha512
  AIDE_EXCLUDE=
  AIDE_REBASE_AFTER_UPDATE=yes
  DISABLE_SERVICES=
  FAIL2BAN=yes
  FIREWALL=yes
  GLANCES_EVENTS=yes
  NOTIFY=yes
  NOTIFY_TIME=07:30
  NOTIFY_ALWAYS=no
  PCP_LOCAL=no
  ROOT_MAIL_TO=
  SSH_KEYS_REVOKED=
  SUDO_ADMINS=
  SUDO_ADMIN_MINUTES=15
  TAILSCALE_GUESTS=
  TAILSCALE_OWNER=
  TAILSCALE_WHITE_LIST=yes
```
<!-- AIDE:FIN -->
