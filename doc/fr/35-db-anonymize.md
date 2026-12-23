# db-anonymize.py - copie anonymisée d'une base Odoo pour le serveur de développement

`db-anonymize.py` fait une **copie anonymisée** d'une base Odoo : les noms, les courriels et les téléphones de **tous les contacts** sont remplacés par de faux. Le résultat est un `.zip` au format d'Odoo, déjà importé une fois pour vrai dans une base temporaire avant d'être annoncé. La base d'origine est seulement lue.

> **Droits** : root pour lire une base du serveur (`pg_dump` sous le compte `postgres`) et pour l'essai d'importation. Une archive lisible (`--input`) peut être anonymisée sans root, avec `--dest` et sans essai d'importation.

## Pour commencer

Sur la **production**, pour que les vraies données n'en sortent jamais :

```bash
sudo db-anonymize.py --db ma_base                                  # la base du serveur
sudo db-anonymize.py --db ma_base --keep-users moi@exemple.org     # en gardant votre compte pour vous connecter
sudo db-anonymize.py --input /var/backups/odoo/ma_base/ma_base_2026-12-23_020000.zip   # une sauvegarde existante
```

Le résultat va dans `/var/lib/db-anonymize/`. Sous `sudo`, il appartient à votre compte pour que vous puissiez le copier.

Sur le **serveur de développement** :

```bash
sudo odoo-backup.sh --restore ma_base_anonymized_2026-12-23_091500.zip --db ma_base_dev
```

ou la page `/web/database/manager` d'Odoo, bouton Restaurer, case « Neutraliser » cochée.

## Ce qui est remplacé

| Donnée | Résultat |
|---|---|
| Nom d'un contact | `Camille Sapin 1532` (le nombre est le numéro du contact), `Groupe Sapin 1532` pour une entreprise |
| Courriel | `contact1532@example.com` ; la même vraie adresse donne la même fausse adresse partout |
| Téléphone | `+1 418-555-0123` (numéros réservés à la fiction) |
| Texte des messages, valeurs de suivi, inscriptions, JSON, pages du site | noms, courriels et téléphones des contacts remplacés dans le texte |
| Rue, NAS, passeport, numéro de taxe, compte bancaire | vidés ou remplacés ; ville, code postal et pays gardés |
| Mots de passe, clés API, sessions, jetons, serveurs de courriel | retirés ou désactivés |
| Photos de personnes et documents déposés | image grise, PDF vide ou petit texte |

Gardés : le nom de votre organisation et son logo, OdooBot, les images du site, des événements et des produits, les modules et leurs réglages.

## Se connecter sur l'autre serveur

Le compte administrateur d'Odoo a l'identifiant `admin` et garde son mot de passe actuel. Les comptes de `--keep-users` restent tels quels. Tous les autres perdent leur mot de passe.

## Pourquoi l'importation ne donne pas d'erreur

1. Les valeurs vides restent vides, les colonnes obligatoires restent remplies, les longueurs maximales sont respectées et les colonnes uniques restent uniques.
2. Les lignes qui échouent sur un autre serveur sont retirées : droits de rôles absents (`GRANT`, `OWNER TO`), réglages d'un PostgreSQL plus récent, extensions d'administration.
3. Le résultat est importé dans une base temporaire, avec un compte ordinaire comme celui d'Odoo, en s'arrêtant à la **première** erreur. Les lignes de chaque table sont ensuite comptées. En cas d'erreur, **aucune archive n'est gardée**.

Avant cet essai, le programme relit l'archive et cherche les vraies valeurs. S'il en reste une, il nomme la colonne et ne garde pas l'archive.

L'autre serveur doit avoir la même version d'Odoo, les mêmes modules et un PostgreSQL de même version ou plus récent.

## Limites connues

- Un prénom seul dans un message (« Bonjour Jean »), un nom d'un seul mot et le nom d'une personne qui n'est pas un contact ne sont pas reconnus dans un texte libre. `--clear-messages` vide les messages.
- Les réponses libres des sondages peuvent contenir un nom : `--columns survey_user_input_line.value_char_box:clear`.
- Avec `--filestore all`, les photos et les documents sont gardés tels quels.
- L'archive contient encore le mot de passe chiffré des comptes gardés : la traiter avec soin.

## Configuration

`/etc/default/db-anonymize.conf`, puis `~/.db-anonymize.conf`, puis la ligne de commande. Clés principales : `DB`, `KEEP_USERS`, `COLUMNS`, `CLEAR_MESSAGES`, `DEST`. Toutes les clés sont dans `doc/fr/db-anonymize.conf.example`.

## Options

<!-- AIDE:DEBUT -->
```text
usage : db-anonymize.py [--anonymize] [--changelog] [--clear-messages] [--columns LIST] [-c FILE]
                       [--config-merge] [--db NAME] [--dest DIR] [--dry-run]
                       [--email-domain DOMAIN] [--filestore safe|all] [--filestore-dir DIR] [-h]
                       [--input FILE] [--keep-addresses] [--keep-users LOGINS] [--lang LANG]
                       [--menu] [--no-import-test] [--pg-user USER] [--report-err] [--theme N]
                       [-v] [--version]

Copie anonymisée d'une base Odoo (noms, courriels et téléphones de tous les contacts), testée et
prête à importer sur un serveur de développement.

options :
  --anonymize           Anonymise ce qui est affiché (adresses IP, courriels, identifiants,
                        jetons) par des pseudonymes stables ; clé ANONYMIZE
  --changelog           Affiche le journal des modifications
  --clear-messages      Vide le texte de tous les messages et courriels (discussions, historique
                        des fiches)
  --columns LIST        Règles pour les colonnes de vos propres modules : TABLE.COLONNE:TYPE,
                        séparées par des virgules ; types : clear, email, keep, name, phone, text
  -c, --config FILE     Fichier de configuration à lire SEUL (sinon : /etc/default/db-
                        anonymize.conf, puis ~/.db-anonymize.conf)
  --config-merge        Réécrit le fichier de configuration d'après la nouvelle configuration par
                        défaut, en gardant les valeurs réglées (copie FICHIER.bak-AAAAMMJJ-
                        HHMMSS), puis quitte
  --db NAME             Base Odoo de ce serveur à copier (défaut : celle de la configuration
                        d'Odoo) ; elle est seulement lue
  --dest DIR            Dossier des résultats (défaut : /var/lib/db-anonymize)
  --dry-run             Lit la source et montre ce qu'elle contient, sans écrire d'archive
  --email-domain DOMAIN
                        Domaine des fausses adresses (défaut : example.com, qui ne reçoit aucun
                        courriel)
  --filestore safe|all  Fichiers : safe (défaut) garde les images du site et remplace les photos
                        de personnes et les documents déposés ; all garde tous les fichiers tels
                        quels
  --filestore-dir DIR   Dossier qui contient les filestores (défaut : trouvé tout seul)
  -h, --help            affiche cette aide et quitte
  --input FILE          Archive existante à anonymiser au lieu d'une base : .zip ou .tar.xz
                        d'odoo-backup.sh ou d'Odoo, .sql, .dump
  --keep-addresses      Garde les rues des contacts (retirées par défaut ; ville, code postal et
                        pays sont toujours gardés)
  --keep-users LOGINS   Utilisateurs gardés tels quels (nom, courriel, mot de passe), séparés par
                        des virgules : votre propre compte, pour vous connecter sur l'autre
                        serveur
  --lang LANG           Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --menu                menu interactif des opérations courantes (dialog si installé ; terminal
                        requis)
  --no-import-test      N'importe pas le résultat dans une base temporaire à la fin
  --pg-user USER        Compte système de PostgreSQL (défaut : postgres ; vide : le compte
                        courant)
  --report-err          Afficher à la fin un rapport d'erreurs à copier-coller (programme,
                        version, serveur, échecs, avertissements)
  --theme N             Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond
                        sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond
                        clair, contraste élevé (THEME dans le fichier de configuration ou dans
                        app-default.conf)
  -v, --verbose         Affiche chaque commande externe exécutée
  --version             affiche la version et quitte
```
<!-- AIDE:FIN -->
