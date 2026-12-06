# app-log-live.py - journal d'Odoo/BBB/Yunohost en temps réel

Suit le journal de l'application (Odoo, BigBlueButton ou YunoHost) en direct et écrit chaque ligne pour un humain : **qui** est derrière une adresse (le nom de la personne connectée, d'après la base, mis en cache), **d'où** (pays), si l'adresse est celle de l'équipe ou d'un lieu nommé, si elle est **bannie** (`[banni : fail2ban|CrowdSec]`). Les requêtes suspectes apparaissent en vidéo inverse ; les requêtes lentes et les erreurs peuvent faire sonner le terminal.

> **Droits** : un utilisateur ordinaire peut lancer le programme, mais il ne voit que les journaux lisibles et l'affichage est incomplet (avis « Droits limités »). Pour un affichage complet : groupes `adm` et `systemd-journal`, ou le rôle `rlq-logs` (voir [Qui doit être root](15-permissions-and-security.md)). Bannir depuis le programme (touche `b`) demande le rôle `rlq-ban` ou root.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Les touches](#les-touches)
- [Options avancées (root ou rôle sudo)](#options-avancées-root-ou-rôle-sudo)
- [Exemples d'utilisation](#exemples-dutilisation)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

Le programme sert à **voir ce qui se passe maintenant**, par exemple pendant une lenteur signalée par des membres ou après une panne.

```bash
app-log-live.py                              # suivre le journal, avec l'historique récent
app-log-live.py --summary --no-follow        # un résumé de la session, puis quitter
app-log-live.py --show-day 2026-12-04        # relire le journal quotidien d'un jour, avec ses couleurs
app-log-live.py --anonymize                  # masquer adresses et courriels (pour une capture d'écran)
```

Les options qui décident de ce qui est affiché (`--app`, `--level`, `--slow`, `--chime`, `--country`) se donnent à la ligne de commande ou dans le fichier de configuration. Le programme indique au démarrage quels fichiers il lit.

### Les options les plus utiles

| Option | À quoi elle sert |
|---|---|
| `--level N` | niveau du tableau de bord (1 à 9) |
| `--health MIN` | alerte de santé toutes les MIN minutes, si quelque chose ne va pas |
| `--slow SECONDS` | seuil des requêtes lentes (5 secondes par défaut) |
| `--chime [N]` | bip quand une erreur s'affiche : 0 = toute erreur, 1 = 4xx, 2 = 5xx et 4xx |
| `--country CC,CC` | n'affiche que les lignes dont l'adresse est dans ces pays (par exemple `CA,FR`) |
| `--advise [DAYS]` | analyse les problèmes des derniers jours, avec causes probables et solutions |
| `--anonymize` | remplace adresses, courriels et identifiants par des pseudonymes stables |
| `--app NAME` | application derrière nginx : `odoo`, `bbb` ou `yunohost` (détectée par défaut) |

### Les touches

| Touche | Effet |
|---|---|
| `?` | menu des touches |
| `Ctrl-G` | tableau de bord : santé, ressources, langues, pages les plus demandées, erreurs d'Odoo |
| `A` | active ou désactive l'anonymisation pendant l'affichage |
| `s` | n'affiche que les lignes suspectes |
| `n` | n'affiche que les adresses introuvables |
| `o` | n'affiche que les lignes contenant un texte |
| `r` | rapport d'erreurs à copier-coller |
| `S` / `I` | dernières inscriptions aux sondages / événements (30 jours) |
| `D` | diagnostic du site : pourquoi la page de maintenance s'affiche |
| `Ctrl-C` | arrêt, avec un résumé de la session |

## Options avancées (root ou rôle sudo)

> **Rôles** : `rlq-logs` pour les lectures sans mot de passe (`ufw status`, `iptables -S INPUT`, `nft list ruleset`, `fail2ban-client status`) ; `rlq-ban` pour bannir depuis le programme ; root pour tout le reste (PostgreSQL, `nginx -T`, service systemd).

```bash
sudo app-log-live.py --install-service       # service systemd : démarré maintenant et à chaque démarrage, relancé s'il s'arrête
sudo app-log-live.py --uninstall-service     # retire le service
app-log-live.py --alert-history --days 7     # historique des alertes des 7 derniers jours (lecture)
app-log-live.py --ack ABC123 --ack-note "bénévole, boucle du client web"   # marquer un constat comme vérifié
app-log-live.py --ack-list                   # constats vérifiés et leur échéance
app-log-live.py --diagnose --diagnose-host www.example.org   # diagnostic du site et du certificat vu par Internet
sudo app-log-live.py --apply --advise 7      # propose les corrections une à une (bannir, courriels en échec, préchauffage)
```

- `--install-service` écrit une unité systemd ; le journal quotidien reste dans le dossier des journaux du programme (`--log-dir`, conservé `LOG_KEEP_DAYS` jours).
- `--apply` demande une question par correction. Le bannissement passe toujours par `nginx-log-audit.sh`, qui vérifie la liste blanche et le score avant d'agir.
- Pour tous les réglages de service et de journal, voir [Toutes les options](#toutes-les-options).

## Exemples d'utilisation

### Scénario 1 : une lenteur signalée par des membres

```bash
app-log-live.py --slow 3 --level 5 --chime 2
```

Les requêtes de plus de 3 secondes ressortent, le tableau de bord est au niveau 5 et un bip sonne pour chaque erreur 5xx. Si une même adresse revient dans les lignes lentes, enquêter dessus avec `nginx-log-audit.sh --investigate` (voir [nginx-log-audit.sh](02-nginx-log-audit.md)).

### Scénario 2 : relire la soirée d'hier

```bash
app-log-live.py --show-day 2026-12-04
```

### Scénario 3 : bilan de la semaine

```bash
app-log-live.py --advise 7
```

### Scénario 4 : partager une capture d'écran sans révéler les personnes

```bash
app-log-live.py --anonymize
```

## Toutes les options

{{HELP}}
