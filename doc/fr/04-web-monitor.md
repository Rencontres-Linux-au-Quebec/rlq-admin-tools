# web-monitor.py - surveillance, sommaires et corrections en une question

Lance les outils de la suite selon un horaire, **n'alerte que s'il faut agir**, et produit un sommaire numéroté du trafic et de la sécurité. C'est le programme par lequel commencer sur un nouveau serveur, et celui à mettre sur une minuterie.

> **Droits** : un utilisateur ordinaire peut lire le sommaire, la liste des utilisateurs, l'état et le contrôle des bannissements (les résultats sont alors incomplets). Installer la minuterie, appliquer des corrections, bannir un compte Odoo demandent root (rôle `rlq-admin-all`, réservé à l'administrateur).

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Ce que fait un passage](#ce-que-fait-un-passage)
- [Options avancées (root)](#options-avancées-root)
- [Utilisateurs connectés suspects](#utilisateurs-connectés-suspects)
- [Historique des alertes](#historique-des-alertes)
- [Exemples d'utilisation](#exemples-dutilisation)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
web-monitor.py --status                          # état de la minuterie, dernier passage, dernière alerte
web-monitor.py --summary --days 7                # sommaire de 7 jours : trafic, blocages, attaques, erreurs
web-monitor.py --list-users --table --sort last --reverse   # identifiants Odoo (ou participants BigBlueButton) avec leur trafic
web-monitor.py --dry-run                         # lance les outils et affiche la décision, sans courriel ni modification
web-monitor.py --unban-check                     # réévalue les bannissements manuels (lecture)
web-monitor.py --alert-history --days 30         # historique des alertes, bannissements et levées
```

### Les options les plus utiles

| Option | À quoi elle sert |
|---|---|
| `--summary --days N` | sommaire chiffré : trafic, blocages, attaques, erreurs, faits marquants |
| `--hourly --days N` | visiteurs et requêtes par heure de la journée, heures les plus calmes |
| `--list-users --table` | tableau des connexions Odoo, avec pages lues et écrites, Mo reçus et envoyés |
| `--list-users --group NOM` | seulement les membres d'un groupe Odoo |
| `--alert-history --days N` | historique des alertes (30 jours par défaut) |
| `--suspect-users` | comptes Odoo connectés dont l'activité est suspecte |
| `--status` | état de la minuterie |

## Ce que fait un passage

1. Lance `nginx-log-audit.sh`, `app-health-check.py` et `app-log-check.py`, puis vérifie les bannissements, les minuteries et le courriel.
2. Décide si quelque chose demande de l'attention. Si oui, envoie une alerte par courriel (relais configuré par `nginx-hardening.sh --update --mail-setup`) et mémorise les adresses recommandées.
3. Dans un terminal, propose de bannir les adresses recommandées une par une (`--no-prompt` pour l'éviter) et d'ouvrir le rapport complet dans `less` (`--no-pager` pour l'éviter).

Les recommandations sont vérifiées : le programme cherche la **vraie cause** (par exemple une règle nginx manquante, et non un bloc `server` qui n'inclut pas le fragment), puis propose la correction.

## Options avancées (root)

> **Rôle** : aucun rôle de bénévole ne couvre ces commandes à ce jour : root (rôle `rlq-admin-all`).

```bash
sudo web-monitor.py --install-timer --interval-hours 1   # minuterie systemd, un passage par heure (1 à 24)
sudo web-monitor.py --uninstall-timer                    # retire la minuterie
sudo web-monitor.py --apply                              # fait les corrections recommandées, une question par correction
sudo web-monitor.py --apply --yes                        # idem, sans questions
sudo web-monitor.py --ban-recommended                    # bannit les adresses recommandées, une par une, avec leur enquête
```

- Les corrections de `--apply` peuvent être des bannissements, un rechargement de nginx, `nginx-hardening.sh --update` ou la réparation d'une minuterie.
- Chaque décision automatique est gardée : les bannissements dans le journal de `nginx-log-audit.sh`, les refus de la porte dans `gate-refusals.tsv`, les alertes dans `alert-history.tsv`.

## Utilisateurs connectés suspects

Le sommaire contient une section **Activité suspecte d'utilisateurs connectés** : chaque compte reçoit un score fait d'indices qui ont chacun une explication innocente. Seule leur somme mérite l'attention.

| Indice | Points |
|---|---|
| URL malveillantes demandées (fichiers sensibles, injections, PHP...) | 3 |
| rafale de pages (15 pages distinctes ou plus en 10 s), outil de script dans le User-Agent, accès refusés, formulaires soumis en masse, adresse partagée par plusieurs comptes, adresse bannie, courriel jetable | 2 chacun |
| connexions échouées, réinitialisations du mot de passe, 6 adresses ou plus, beaucoup d'erreurs 4xx, nouveau compte (moins de 7 jours), domaine du courriel mal écrit | 1 chacun |

2 à 3 points = *à surveiller* ; 4 points et plus = *suspect*. Les comptes surveillés sont toujours listés.

```bash
web-monitor.py --suspect-users                      # la liste, puis une enquête sur chacun
web-monitor.py --investigate-user user@example.org  # enquête sur un compte : fiche, toutes ses adresses, activité, courriel
web-monitor.py --watch-odoo-user user@example.org   # toujours listé, marqué [surveillé] dans app-log-live.py
sudo web-monitor.py --ban-odoo-user user@example.org     # archive le compte et bannit ses adresses (après confirmation)
sudo web-monitor.py --unban-odoo-user user@example.org   # rétablit le compte et débannit ses adresses
```

- **Enquête** : fiche du compte dans Odoo, chaque adresse utilisée (examinée comme `nginx-log-audit.sh --investigate`), les autres comptes vus sur ces adresses, l'activité sur tout l'historique conservé, le courriel (syntaxe, domaine jetable). Les recherches sur Internet (StopForumSpam, Gravatar, recherche Web) envoient l'adresse à des tiers : elles ne se font qu'après un oui, ou avec `--internet`.
- **Bannissement** : le compte est archivé (plus de connexion, sessions terminées) et les adresses utilisées par *aucun autre compte* sont bannies. Les comptes internes et l'administrateur ne sont jamais archivés.

## Historique des alertes

`web-monitor.py --alert-history --days 30` montre, de la plus ancienne à la plus récente :

- les **alertes** de chaque passage, qu'un courriel soit parti ou non ;
- les **problèmes vus en direct** par `app-log-live.py` (attaques, arrêts d'Odoo, nginx, PostgreSQL, erreurs) ;
- les **bannissements et levées**, manuels et automatiques ; un bannissement automatique a pour justification « fail2ban `<prison>` » ;
- les **bannissements automatiques refusés** par la porte de `nginx-log-audit.sh` (score insuffisant ou adresse protégée).

## Exemples d'utilisation

### Scénario 1 : mise en place sur un serveur

```bash
sudo web-monitor.py --install-timer --interval-hours 1
web-monitor.py --status
```

### Scénario 2 : un compte Odoo semble avoir été utilisé de façon anormale

1. Lister les comptes suspects, classés par score :
   ```bash
   web-monitor.py --suspect-users
   ```
2. Enquêter sur le compte :
   ```bash
   web-monitor.py --investigate-user user@example.org
   ```
   Le programme demande avant de chercher le courriel sur Internet.
3. Si le doute persiste sans preuve suffisante, surveiller sans agir :
   ```bash
   web-monitor.py --watch-odoo-user user@example.org
   ```
4. Si les preuves sont claires, archiver le compte et bannir ses adresses (root) :
   ```bash
   sudo web-monitor.py --ban-odoo-user user@example.org
   ```
   Pour annuler : `sudo web-monitor.py --unban-odoo-user user@example.org`.

### Scénario 3 : le sommaire du lundi matin

```bash
web-monitor.py --summary --days 7
web-monitor.py --hourly --days 14     # à quelles heures placer une maintenance
```

## Toutes les options

{{HELP}}
