# nginx-log-audit.sh - rapport des journaux nginx, enquêtes et bannissements

Lit les journaux d'accès nginx du site (`dev`, `lab` ou `prod`, par défaut le profil détecté) et produit un rapport numéroté : robots, refus, attaques, recherches de fichiers sensibles, rafales de pages, requêtes parallèles, identités de robots qui changent. Il peut ensuite proposer de bannir les adresses fautives. Chaque exécution n'analyse que **ce qui est nouveau** depuis la précédente.

> **Droits** : un utilisateur ordinaire peut lire le rapport, les statistiques et les enquêtes (les journaux protégés manquent alors au résultat). Bannir, lever un bannissement, exporter ou importer les bannissements demande le rôle `rlq-ban` (ou root). Voir [Qui doit être root](15-permissions-and-security.md).

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Comment un bannissement est décidé](#comment-un-bannissement-est-décidé)
- [Options avancées (root ou rôle sudo)](#options-avancées-root-ou-rôle-sudo)
- [Exemples d'utilisation](#exemples-dutilisation)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
nginx-log-audit.sh prod                          # rapport des nouveautés, puis proposition de bannissements
nginx-log-audit.sh prod --last 24 --no-prompt   # rapport des 24 dernières heures, sans question
nginx-log-audit.sh --stats --details             # statistiques : codes, adresses, identités des robots
nginx-log-audit.sh --investigate 203.0.113.7     # enquête sur une adresse : tout l'historique et le propriétaire du bloc (RDAP)
nginx-log-audit.sh --evidence 203.0.113.7        # preuves pour et contre un bannissement, en lecture seule
nginx-log-audit.sh --init-all                    # analyser tout l'historique, rotations comprises
```

Le rapport est numéroté : chaque section indique ce qu'elle a trouvé et pourquoi c'est signalé. Une adresse n'est jamais bannie par la simple lecture du rapport.

### Les options les plus utiles

| Option | À quoi elle sert |
|---|---|
| `prod`, `dev`, `lab` | choisit le journal du site à lire |
| `--last HOURS` | limite toutes les sections aux N dernières heures |
| `--investigate IP` | enquête complète : historique, propriétaire du bloc, VPN ou Tor, verdict et commande recommandée |
| `--evidence IP` | preuves pour et contre un bannissement, sans rien demander ni bannir |
| `--no-prompt` | ne propose pas de bannir à la fin du rapport (utile en tâche planifiée) |
| `--stats --details` | statistiques détaillées du trafic |
| `--ban-history` | journal des bannissements, manuels et automatiques (lecture) |

## Comment un bannissement est décidé

Le programme attribue des **indices** à chaque adresse : recherche de fichiers sensibles (`.env`, `.git/`), envois répétés des formulaires de mot de passe ou d'inscription, énumération des combinaisons de filtres (`/event?tags=[7,+3]`), rafales de pages, requêtes dynamiques parallèles, nombreuses identités de robot, injections SQL. Une adresse est **proposée** au bannissement à partir de `--ban-threshold` indices (3 par défaut), et seulement si le verdict de l'enquête le confirme.

Garde-fous :

- les adresses de la liste blanche et des lieux `[protégée]` ne sont jamais proposées ;
- une adresse qui appartient à un **CDN** (Cloudflare, Akamai...) n'est jamais bannie sans signature d'attaque claire : nginx voit alors le nœud du CDN, pas le visiteur ;
- un bannissement manuel est réévalué chaque jour par `--unban-check`.

Verdicts de `--investigate` :

| Verdict | Quand |
|---|---|
| NE PAS BANNIR / LEVER LE BANNISSEMENT | adresse protégée (liste blanche, lieu protégé), moteur de recherche vérifié, compte Odoo connecté, nœud d'un CDN |
| BANNIR / GARDER LE BANNISSEMENT | signe fort (fichiers sensibles, erreurs en masse, faux moteur de recherche, capteur catch-all) ou score au seuil avec un signe d'hostilité |
| LAISSER À FAIL2BAN | signe fort, mais score sous le seuil : fail2ban suffit |
| REFUSER LE ROBOT PAR SON NOM | aucun signe d'hostilité, mais le robot se nomme dans son User-Agent et n'est pas encore dans `bot_blocker.conf` |
| LEVER LE BANNISSEMENT | adresse bannie sans signe d'hostilité |
| AUCUNE ACTION | rien à signaler |

La durée d'un bannissement dépend de la **provenance** de l'adresse : hébergeur ou nuage 365 jours, fournisseur d'accès 90 jours, inconnue 365 jours. Ces valeurs se règlent avec `--ban-days-hosting`, `--ban-days-isp` et `--ban-days-other` (0 = sans expiration).

## Options avancées (root ou rôle sudo)

> **Rôle `rlq-ban`** : `sudo rlq-role-run ban IP RAISON`, `sudo rlq-role-run unban IP RAISON`, `sudo rlq-role-run investigate IP`, `sudo rlq-role-run ban-history`. Sans ce rôle : root.

```bash
sudo nginx-log-audit.sh --ban 203.0.113.7 --reason "scanner de fichiers .env"
sudo nginx-log-audit.sh --ban 203.0.113.7 --ban-days 30 --reason "test"   # durée de ce bannissement seulement
sudo nginx-log-audit.sh --unban 203.0.113.7 --reason "vérifié : navigation normale"
sudo nginx-log-audit.sh --unban-expired          # lève les bannissements dont l'échéance est passée (aperçu, puis confirmation)
sudo nginx-log-audit.sh --unban-low-score        # liste les adresses bannies que l'enquête recommande de lever
nginx-log-audit.sh --export-bans > bans.txt      # exporter les bannissements manuels
sudo nginx-log-audit.sh --import-bans bans.txt   # importer (aperçu, puis confirmation)
```

- `--reason TEXTE` est enregistré dans le journal des bannissements. Sans `--reason` et avec `--yes`, la justification est notée « automatique ».
- `--unban IP` lève **tous** les bannissements de l'adresse : la règle du pare-feu, chaque jail fail2ban qui la tient, et la liste CrowdSec (l'adresse est aussi retirée de la liste de synchronisation, sinon elle serait rebloquée).
- `--unban-expired` est lancé chaque jour à 4 h 23 par `/etc/cron.d/nginx-log-audit-expiry` (journal : `/var/log/nginx-log-audit-expiry.log`).
- Revue quotidienne des bannissements manuels, en root :

```
0 7 * * * root /root/scripts/nginx-log-audit.sh prod --unban-check --no-prompt
```

### Notes pour les administrateurs

- Les refus produits par nos règles nginx sont journalisés dans `blocked-probes.log`, pas dans les journaux des sites. Les enquêtes les lisent aussi : sinon une adresse bannie semblerait n'avoir fait aucune requête.
- Les adresses des comptes Odoo ne sont pas accusées à tort : une session Odoo ne note pas l'adresse IP, donc la liste des comptes actifs n'est affichée que si l'adresse a demandé une page de session.
- Le pays affiché est celui du serveur du réseau, pas celui de la personne : il n'est pas un critère.

## Exemples d'utilisation

### Scénario 1 : enquête après une attaque sur le site

1. Voir ce qui s'est passé pendant les 24 dernières heures, sans proposer de bannissement :
   ```bash
   nginx-log-audit.sh prod --last 24 --no-prompt
   ```
2. Repérer les adresses qui reviennent dans les sections « attaques » ou « fichiers sensibles », par exemple `203.0.113.7`.
3. Enquêter sur l'adresse (tout l'historique, propriétaire du bloc, VPN ou Tor) :
   ```bash
   nginx-log-audit.sh --investigate 203.0.113.7
   ```
   Si l'enquête montre des comptes Odoo connectés depuis cette adresse, enquêter sur le compte avec `web-monitor.py --investigate-user` (voir [web-monitor.py](04-web-monitor.md)).
4. Relire les preuves avant de décider :
   ```bash
   nginx-log-audit.sh --evidence 203.0.113.7
   ```
5. Si le verdict est « BANNIR », bannir avec une justification écrite, qui restera dans le journal (rôle `rlq-ban` ou root) :
   ```bash
   sudo nginx-log-audit.sh --ban 203.0.113.7 --reason "scanner de fichiers .env"
   ```

### Scénario 2 : une personne légitime est bloquée

Une adresse bannie signale qu'elle n'accède plus au site. Retrouver l'historique, puis lever seulement si le verdict le permet :

```bash
nginx-log-audit.sh --investigate 198.51.100.4
sudo nginx-log-audit.sh --unban 198.51.100.4 --reason "vérifié : navigation normale d'un membre"
```

### Scénario 3 : qui a banni quoi, et quand

```bash
sudo nginx-log-audit.sh --ban-history
```

## Toutes les options

{{HELP}}
