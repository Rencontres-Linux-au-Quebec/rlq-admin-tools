# zip-versions.py - versions contenues dans les archives livrées

Lit des archives `.zip` **sans les extraire** et indique les versions des programmes, de la configuration et des modules Odoo qu'elles contiennent. Il désigne l'archive la plus récente de chaque type, et vérifie que le **nom** et le **contenu** d'une archive concordent (même majeur et mineur).

> **Droits** : **entièrement utilisable sans root**, il lit des fichiers `.zip`. Une comparaison avec une installation (`--installed`, `--nginx-dir`) peut demander root si certains dossiers ne sont pas lisibles.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Nom des archives](#nom-des-archives)
- [Comparer avec ce qui est installé](#comparer-avec-ce-qui-est-installé)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
zip-versions.py ~/Téléchargements            # section « ARCHIVES À JOINDRE » : ce qu'il faut envoyer au serveur
zip-versions.py --help
```

## Nom des archives

Le nom est le nom du programme, puis `MAJEUR.MINEUR`, sans la date : `nginx-tools.1.111.zip`, `nginx-tools-tests.1.170.zip`, `rlq_survey_report.18.0.1.107.0.zip`. Le dossier de premier niveau n'a **aucune version** (`nginx-tools/`).

Déployez toujours l'archive des programmes et celle des tests **ensemble**, avec le même majeur et mineur : une suite de tests ancienne ne doit jamais tester de nouveaux programmes.

## Comparer avec ce qui est installé

```bash
zip-versions.py --installed /root/scripts --nginx-dir /etc/nginx
```

Le programme compare les versions installées avec celles des archives, pour voir ce qui reste à mettre à jour.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : zip-versions.py [--anonymize] [--changelog] [-c FILE] [--config-merge] [-h]
                       [--installed [DIR]] [--lang LANG] [--menu] [--nginx-dir DIR] [--report-err]
                       [--version]
                       [ZIP_OR_DIR ...]

Versions des programmes et de la configuration contenues dans les archives du projet (sans les
extraire) ; désigne l'archive la plus récente de chaque type, à joindre à la discussion.

arguments :
  ZIP_OR_DIR         archives .zip, ou répertoires dont les .zip sont examinés (défaut :
                     répertoire courant)

options :
  --anonymize        Anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons)
                     par des pseudonymes stables ; clé ANONYMIZE
  --changelog        Affiche le journal des modifications
  -c, --config FILE  Fichier de configuration à lire SEUL (sinon : /etc/default/zip-versions.conf,
                     puis le fichier personnel .zip-versions.conf ; options en MAJUSCULES :
                     INSTALLED, LANGUAGE, NGINX_DIR)
  --config-merge     Rewrite the configuration file from the NEW default configuration (example of
                     the current language), keeping the values set in the file read until now; the
                     old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file
                     only). Then exit
  -h, --help         affiche cette aide et quitte
  --installed [DIR]  Compare aussi avec l'installation : programmes de DIR (défaut :
                     /root/scripts), configuration de --nginx-dir
  --lang LANG        Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --menu             menu interactif des opérations courantes (dialog si installé ; terminal
                     requis)
  --nginx-dir DIR    Avec --installed : configuration nginx déployée (défaut : /etc/nginx)
  --report-err       Afficher à la fin un rapport d'erreurs à copier-coller (programme, version,
                     serveur, échecs, avertissements)
  --version          affiche la version et quitte
```
<!-- AIDE:FIN -->
