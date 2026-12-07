# odoo-mail-retry.py - lister et renvoyer les courriels en échec

Lit la base d'Odoo et liste les courriels à l'état **exception** (échec d'envoi) : sujet, date, destinataires (masqués, sauf avec `--details`) et une cause classée *transitoire* ou *PERMANENTE*. Un menu propose ensuite de renvoyer tous les courriels, un lot des plus anciens, ou une sélection.

> **Droits** : **refusé sans root**, car tout passe par PostgreSQL. Sans root, seul un accès accordé dans `sudoers` à `sudo -n -u postgres` permet de le lancer. Aucun rôle de bénévole ne couvre ce programme : root (rôle `rlq-admin-all`).

## Sommaire

- [Ce que fait le programme](#ce-que-fait-le-programme)
- [Options avancées (root)](#options-avancées-root)
- [Adresses invalides des inscriptions](#adresses-invalides-des-inscriptions)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Ce que fait le programme

- Lister les courriels en échec, avec leur cause probable. Une cause *transitoire* (serveur de courriel momentanément indisponible) se règle souvent en renvoyant. Une cause *PERMANENTE* (adresse invalide, expéditeur refusé) ne se règle pas en renvoyant.
- Renvoyer : le courriel repasse à l'état *sortant* (comme le bouton « Réessayer » d'Odoo), et l'action planifiée d'Odoo l'envoie.

Le programme est le **seul de la suite qui écrit dans la base d'Odoo**. Chaque action est consignée dans `/var/lib/nginx-tools/mail-retry.log`. Il ne renvoie jamais sans terminal, sauf avec `--resend --yes`.

## Options avancées (root)

```bash
sudo odoo-mail-retry.py --db mabase --days 30            # lister les échecs des 30 derniers jours
sudo odoo-mail-retry.py --resend --yes --batch 10        # sans question : les 10 plus anciens
sudo odoo-mail-retry.py --sent 20                        # les 20 derniers courriels envoyés
```

Note pour les administrateurs : `mail.mail` hérite de `mail.message`, donc le **sujet** est dans `mail_message.subject`. Une écriture directe en SQL ne vide pas le cache des paramètres d'Odoo : ne jamais s'en servir pour changer un réglage.

## Adresses invalides des inscriptions

Avant les courriels en échec, le programme liste les inscriptions aux événements dont l'adresse est invalide, avec la correction suggérée (par exemple `marie@hotmail'com` devient `marie@hotmail.com`). Le menu les corrige toutes (`a`) ou une à une (`c`). `--invalid-emails` ne montre que celles-ci ; `--fix --yes` applique les suggestions sans question.

Une correction modifie, en une seule transaction, l'inscription, son contact (seulement s'il avait la même adresse erronée) et les courriels en échec de cette inscription, qui repassent « En attente ». L'identifiant d'un compte Odoo n'est jamais modifié.

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : quand un courriel part de la plateforme sans arriver (confirmations d'inscription, rappels d'événement), il reste en échec dans Odoo. Ce programme les liste et explique pourquoi, pour que vous puissiez dire à l'administrateur quoi faire.

**Ce que vous pouvez faire** :

- Vous ne pouvez pas lancer le programme : il lit la base de données et refuse sans root. Demandez à l'administrateur la liste des échecs.
- Dans Odoo même, vous pouvez corriger l'adresse d'une inscription, si vous en avez le droit. Le module `rlq_survey_report` signale les adresses invalides avec une correction suggérée (voir [rlq_survey_report](14-rlq_survey_report.md)).

**Comment transmettre un problème** : indiquer le sujet du courriel, la date, et la cause affichée. Une cause *transitoire* (serveur de courriel momentanément indisponible) se règle souvent en renvoyant. Une cause *PERMANENTE* (adresse invalide, expéditeur refusé) ne se règle pas en renvoyant : il faut corriger la donnée.

### Administrateur Odoo (root)

**Lister les échecs** :

```bash
sudo odoo-mail-retry.py --db mabase --days 30
```

Les destinataires sont masqués, sauf avec `--details`.

**Renvoyer** : au menu, choisir tous les courriels, un lot des plus anciens, ou une sélection. Sans question (cron, script) :

```bash
sudo odoo-mail-retry.py --resend --yes --batch 10
```

Le courriel repasse à l'état *sortant* (comme le bouton « Réessayer » d'Odoo) : l'action planifiée d'Odoo l'envoie ensuite. Chaque action est consignée dans `/var/lib/nginx-tools/mail-retry.log`.

**Contrôler l'envoi récent** : `sudo odoo-mail-retry.py --sent 20` montre les vingt derniers courriels partis.

**Adresses invalides des inscriptions** : le programme liste d'abord les inscriptions dont l'adresse est mal écrite, avec une correction suggérée (par exemple `marie@hotmail'com` devient `marie@hotmail.com`). `--fix --yes` applique toutes les suggestions. Une correction met à jour l'inscription, son contact (seulement si l'adresse y était identique), et ses courriels en échec. L'identifiant d'un compte n'est jamais modifié.

**Règle de prudence** : le programme est le seul de la suite qui écrit dans la base d'Odoo. Ne lui faire écrire que sur une copie testée, et jamais en changeant un paramètre par une écriture SQL directe : le cache des paramètres d'Odoo ne serait pas vidé.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : odoo-mail-retry.py [--anonymize] [--batch N] [--changelog] [-c FILE] [--config-merge]
                          [--days N] [--db NAME] [--details] [--fix] [-h] [--interval SECONDS]
                          [--invalid-emails] [--lang LANG] [--menu] [--no-prompt] [--report-err]
                          [--resend] [--sent N] [--theme N] [-v] [--version] [--yes]

Liste des courriels d'Odoo non envoyés (titre, date, destinataires, cause), puis proposition de
les renvoyer.

options :
  --anonymize         Anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons)
                      par des pseudonymes stables ; clé ANONYMIZE
  --batch N           Taille d'un lot de renvoi (choix « l » du menu : les N plus anciens ; défaut
                      10) ; avec --resend --yes : renvoie seulement les N plus anciens
  --changelog         Affiche le journal des modifications
  -c, --config FILE   Ce fichier de configuration SEUL (défaut : /etc/default/odoo-mail-
                      retry.conf, puis ~/.odoo-mail-retry.conf ; clés BATCH, DAYS, DB, DETAILS,
                      LANGUAGE, NO_PROMPT)
  --config-merge      Rewrite the configuration file from the NEW default configuration (example
                      of the current language), keeping the values set in the file read until now;
                      the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file
                      only). Then exit
  --days N            Courriels des N derniers jours (défaut : 30)
  --db NAME           Base Odoo (défaut : toutes les bases qui ont des courriels)
  --details           Adresses des destinataires en entier (masquées par défaut)
  --fix               Avec --yes : corriger les adresses invalides des inscriptions avec la
                      correction SUGGÉRÉE et renvoyer leurs courriels, sans question
  -h, --help          affiche cette aide et quitte
  --interval SECONDS  Renvoie UN courriel à la fois, en attendant son envoi par Odoo et SECONDES
                      entre deux courriels (0 : tous d'un coup, comme avant ; clé INTERVAL)
  --invalid-emails    Seulement les inscriptions aux événements dont l'adresse courriel est
                      invalide (marieb.essai@gmail'com, gmial.com…) avec la correction suggérée,
                      puis l'offre de corriger l'inscription et son contact et de renvoyer le
                      courriel
  --lang LANG         Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --menu              menu interactif des opérations courantes (dialog si installé ; terminal
                      requis)
  --no-prompt         Liste seulement : aucune question, même sur un terminal
  --report-err        Afficher à la fin un rapport d'erreurs à copier-coller (programme, version,
                      serveur, échecs, avertissements)
  --resend            Avec --yes : renvoie sans poser de question
  --sent N            Affiche les N derniers courriels ENVOYÉS (titre, date, destinataires) et
                      quitte, sans la liste des échecs
  --theme N           Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond sombre
                      ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond clair,
                      contraste élevé (THEME dans le fichier de configuration ou dans app-
                      default.conf)
  -v, --verbose       Affiche chaque commande externe exécutée
  --version           affiche la version et quitte
  --yes               Avec --resend : confirme le renvoi (sans cela, jamais de renvoi sans
                      terminal)
```
<!-- AIDE:FIN -->
