# app-log-check.py - analyse du journal d'Odoo

Lit le journal systemd du service d'Odoo (détecté parmi `erplibre.service` et `erplibre_erplibre.service`, ou `--service`) et classe ce qu'il trouve en sections numérotées : attaques de protocole, traces Python regroupées par signature, autres erreurs, bruit connu, diagnostics, courriels non envoyés.

Par défaut, il n'analyse que ce qui est **nouveau** depuis la dernière exécution. `--full-history` prend tout l'historique disponible, `--last HEURES` limite la fenêtre.

> **Droits** : un utilisateur ordinaire ne lit que les journaux auxquels il a accès ; le rapport est alors partiel (avis « Droits limités »). Les courriels non envoyés et les données d'Odoo demandent root. Pour lire le journal systemd sans root, le rôle `rlq-logs` ajoute les groupes `adm` et `systemd-journal`.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Lire le rapport par heure](#lire-le-rapport-par-heure)
- [Courriels non envoyés](#courriels-non-envoyés)
- [Options avancées (root ou rôle sudo)](#options-avancées-root-ou-rôle-sudo)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
app-log-check.py                                 # ce qui est nouveau depuis la dernière exécution
app-log-check.py --errors-only --full-trace      # seulement le détail des erreurs, avec toute la trace Python
app-log-check.py --last 6                        # les 6 dernières heures
app-log-check.py --by-hour --days 7 --top 15     # problèmes par heure et par jour (n'utilise pas la position mémorisée)
```

## Lire le rapport par heure

`--by-hour` rapporte les erreurs, les pages en erreur et les « Session expired », avec leurs pointes. Un flot de milliers de lignes « Session expired » vient en général d'**un onglet resté ouvert**, pas d'un défaut du serveur. Le rapport indique si un client ou plusieurs sont en cause et si les pointes coïncident avec des redémarrages.

Deux adresses pour un même compte signifient un compte utilisé sur deux postes. Odoo permet plusieurs sessions simultanées par compte.

## Courriels non envoyés

Causes typiques repérées par le programme (lecture seule, Odoo n'est jamais modifié) : 452 « Maximum number of messages per session » (réduire `mail.session.batch.size`), 503 « Multiple MAIL commands » (conséquence du 452), expéditeur rejeté par le serveur sortant (filtre d'expéditeur, `mail.default.from`, `mail.catchall.domain`). Pour les renvoyer, voir [odoo-mail-retry.py](11-odoo-mail-retry.md).

## Options avancées (root ou rôle sudo)

> **Rôle `rlq-logs`** : lecture du journal systemd (groupes `adm` et `systemd-journal`). Sans rôle, pour la base d'Odoo : root.

```bash
sudo app-log-check.py --namespace odoo           # si le service est isolé avec LogNamespace=
sudo app-log-check.py --service erplibre.service # forcer l'unité systemd
```

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : relire ce qu'Odoo a écrit dans son journal (erreurs, traces Python, sessions expirées) sans avoir à lire des milliers de lignes. Le programme regroupe ce qui se ressemble et ne vous montre que ce qui est nouveau.

**Pas à pas** :

1. Le rapport de ce qui est nouveau depuis la dernière fois :
   ```bash
   app-log-check.py
   ```
2. Si une erreur est signalée, en voir le détail complet :
   ```bash
   app-log-check.py --errors-only --full-trace
   ```
3. Pour voir les tendances de la semaine, heure par heure :
   ```bash
   app-log-check.py --by-hour --days 7 --top 15
   ```

**Comment lire les « Session expired »** : un grand nombre vient en général d'un onglet resté ouvert, pas d'un défaut du serveur. Si deux adresses apparaissent pour un même compte, ce compte est utilisé sur deux postes. Odoo permet plusieurs sessions simultanées.

**Quand alerter l'administrateur** : une trace Python qui se répète, une erreur 5xx, ou un pic d'erreurs qui coïncide avec un redémarrage.

### Administrateur Odoo (root)

**Lire le journal d'un service isolé** (si le service utilise un espace de noms de journal) :

```bash
sudo app-log-check.py --namespace odoo
```

**Forcer l'unité systemd** si le nom détecté est mauvais :

```bash
sudo app-log-check.py --service erplibre.service
```

**Courriels non envoyés** : le programme les signale avec leur cause probable. Les causes les plus fréquentes et leur remède :

- `452 Maximum number of messages per session` : réduire la taille des lots (`mail.session.batch.size`) dans Odoo.
- `503 Multiple MAIL commands` : une conséquence du 452, elle disparaît avec lui.
- Expéditeur rejeté par le serveur sortant : vérifier `mail.default.from` et `mail.catchall.domain`.

Le programme ne modifie jamais Odoo. Pour renvoyer les courriels en échec, voir [odoo-mail-retry.py](11-odoo-mail-retry.md).

**Règle à retenir** : le rapport ne montre que ce qui est nouveau. Pour une analyse complète d'une période, ajoutez `--full-history` ou `--last HEURES`.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : app-log-check.py [--anonymize] [--app NAME] [--by-hour] [--changelog] [-c FILE]
                        [--config-merge] [--days N] [--errors-only] [--full-trace] [-h] [--full-history]
                        [--lang LANG] [--last HOURS] [--menu] [--namespace NAMESPACE]
                        [--report-err] [--service SERVICE] [--theme N] [--top N] [-v] [--version]

Analyse le journal systemd d'Odoo pour attaques protocole et traces Python.

options :
  --anonymize           Anonymise ce qui est affiché (adresses IP, courriels, identifiants,
                        jetons) par des pseudonymes stables ; clé ANONYMIZE
  --app NAME            Application derrière nginx (profil apps/NOM.conf : odoo, bbb…) — détectée
                        automatiquement par défaut
  --by-hour             Rapport des problèmes PAR HEURE ET PAR JOUR (erreurs, pages en erreur, «
                        Session expired » et leurs pics) sur les --days derniers jours ; n'utilise
                        ni ne modifie la position mémorisée
  --changelog           Affiche le changelog
  -c, --config FILE     Fichier de configuration à lire SEUL (sinon : /etc/default/app-log-
                        check.conf, puis le fichier personnel .app-log-check.conf ; options en
                        MAJUSCULES : APP, DAYS, ERRORS_ONLY, FULL_TRACE, LANGUAGE, NAMESPACE,
                        SERVICE, TOP, VERBOSE)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --days N              Avec --by-hour : jours analysés (défaut : 7)
  --errors-only         Seulement le DÉTAIL des erreurs : traces Python [2], autres erreurs [3] et
                        diagnostics [5] (ni attaques protocole, ni bruit connu, ni sommaire)
  --full-trace          Affiche la trace complete pour chaque groupe (pas juste un exemple)
  -h, --help            affiche cette aide et quitte
  --full-history                Analyse tout l'historique disponible du journal
  --lang LANG           Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --last HOURS          Restreint aux HEURES dernieres heures
  --menu                menu interactif des opérations courantes (dialog si installé ; terminal
                        requis)
  --namespace NAMESPACE
                        Namespace de journal a interroger (ex. 'odoo' si le service a ete isole
                        via LogNamespace=). Sans cette option : namespace par defaut (comportement
                        d'avant toute isolation).
  --report-err          Afficher à la fin un rapport d'erreurs à copier-coller (programme,
                        version, serveur, échecs, avertissements)
  --service SERVICE     Unité systemd à interroger (défaut : auto-détection parmi
                        erplibre.service, erplibre_erplibre.service)
  --theme N             Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond
                        sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond
                        clair, contraste élevé (THEME dans le fichier de configuration ou dans
                        app-default.conf)
  --top N               Avec --by-hour : pages et messages affichés (défaut : 15)
  -v, --verbose         Affiche chaque commande externe executee (journalctl, systemctl)
  --version             affiche la version et quitte
```
<!-- AIDE:FIN -->
