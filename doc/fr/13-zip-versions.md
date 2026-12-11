# zip-versions.py - versions contenues dans les archives livrées

Lit des archives `.zip` **sans les extraire** et indique les versions des programmes, de la configuration et des modules Odoo qu'elles contiennent. Il désigne l'archive la plus récente de chaque type, et vérifie que le **nom** et le **contenu** d'une archive concordent (même majeur et mineur).

> **Droits** : **entièrement utilisable sans root**, il lit des fichiers `.zip`. Une comparaison avec une installation (`--installed`, `--nginx-dir`) peut demander root si certains dossiers ne sont pas lisibles.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Nom des archives](#nom-des-archives)
- [Comparer avec ce qui est installé](#comparer-avec-ce-qui-est-installé)
- [Guide par profil](#guide-par-profil)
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
zip-versions.py --installed /opt/rlq-admin-tools --nginx-dir /etc/nginx
```

Le programme compare les versions installées avec celles des archives, pour voir ce qui reste à mettre à jour.

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : avant d'envoyer une archive au serveur, vérifier que vous envoyez les bons fichiers, au bon numéro de version. Le programme lit les archives sans les extraire.

**Pas à pas** :

1. Placer les archives téléchargées dans un dossier (par exemple `~/Téléchargements`), puis lancer :
   ```bash
   zip-versions.py ~/Téléchargements
   ```
2. Lire la section « ARCHIVES À JOINDRE » : c'est la liste de ce qu'il faut transmettre à l'administrateur.
3. Vérifier que le nom et le contenu d'une archive concordent. Un écart est signalé.

**Règle à retenir** : les archives des programmes et celles des tests se déploient **ensemble**, avec le même majeur et le même mineur. Une suite de tests ancienne ne doit jamais tester de nouveaux programmes.

### Administrateur Odoo (root)

**Comparer avec ce qui est installé** :

```bash
zip-versions.py --installed /opt/rlq-admin-tools --nginx-dir /etc/nginx
```

Le programme indique quels programmes sont en retard par rapport aux archives reçues.

**Procédure de mise à jour** :

1. Lire la section « ARCHIVES À JOINDRE » et vérifier le majeur et le mineur de chaque archive.
2. Sauvegarder l'installation actuelle (`odoo-backup.sh` pour Odoo, et une copie de `/opt/rlq-admin-tools`).
3. Mettre à jour le dépôt Git, qui contient les programmes et les tests (voir [Installation et mise à jour avec Git](32-installation-git.md)) :
   ```bash
   sudo /opt/rlq-admin-tools/rlq.sh --fetch
   ```
4. Lancer les tests avant de mettre en service.

**Pourquoi c'est important** : une archive de programmes plus récente que sa suite de tests est un piège silencieux. Tout passe, mais rien ne vérifie vraiment le nouveau code.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : zip-versions.py [--anonymize] [--changelog] [-c FILE] [--config-merge] [-h]
                       [--installed [DIR]] [--lang LANG] [--menu] [--nginx-dir DIR] [--report-err]
                       [--theme N] [-v] [--version]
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
  --theme N          Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond sombre ;
                     2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond clair, contraste
                     élevé (THEME dans le fichier de configuration ou dans app-default.conf)
  -v, --verbose      Affiche chaque commande externe lancée et chaque requête web (sur la sortie
                     d'erreur)
  --version          affiche la version et quitte
```
<!-- AIDE:FIN -->
