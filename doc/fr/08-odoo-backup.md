# odoo-backup.sh - sauvegarde et restauration d'Odoo

Sauvegarde chaque base configurée (ou détectée) au format de la page *Gérer les bases de données* d'Odoo : dump texte, `manifest.json` et dossier `filestore`, empaquetés en `.zip` (importable par la page d'Odoo) ou en `.tar.xz`.

> **Droits** : un utilisateur ordinaire peut lancer `--dry-run`. La sauvegarde réelle, la restauration et les minuteries demandent root, ou le compte PostgreSQL. Aucun rôle de bénévole ne couvre ces commandes (rôle `rlq-admin-all`).

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Garanties](#garanties)
- [Options avancées (root)](#options-avancées-root)
- [Configuration](#configuration)
- [Chiffrer la copie hors du serveur](#chiffrer-la-copie-hors-du-serveur)
- [Exemples d'utilisation](#exemples-dutilisation)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
odoo-backup.sh --dry-run            # montre ce qui serait sauvegardé, sans rien écrire
odoo-backup.sh --help               # toutes les options
```

## Garanties

- **La restauration n'écrase jamais** : une base ou un filestore existant est refusé. On restaure sous un nouveau nom, puis on bascule.
- **Rétention** : `KEEP_RECENT_DAYS` garde *toutes* les sauvegardes des N derniers jours, puis `KEEP_DAILY`, `KEEP_WEEKLY` et `KEEP_MONTHLY` gardent la dernière de chaque jour, semaine et mois.
- **Copie hors du serveur** : `REMOTE=utilisateur@hôte:/chemin` copie avec `rsync`. Une sauvegarde qui reste seulement sur le serveur n'en est pas vraiment une. `--status` dit si une copie existe hors du serveur.
- **Copie chiffrée** : avec `ENCRYPT_TO`, la copie envoyée à `REMOTE` est chiffrée (voir [Chiffrer la copie hors du serveur](#chiffrer-la-copie-hors-du-serveur)).
- Le dossier de sauvegarde est en mode 700. `pg_dump` s'exécute sous le compte `PG_USER` (`postgres` par défaut).

## Options avancées (root)

```bash
sudo odoo-backup.sh                                   # sauvegarder toutes les bases configurées
sudo odoo-backup.sh --db mabase --dest /mnt/sauvegarde
sudo odoo-backup.sh --status                          # sauvegardes présentes, âge de la dernière, minuterie, copie distante
sudo odoo-backup.sh --test-restore                    # restaure la dernière sauvegarde dans une base temporaire, contrôle, puis supprime
sudo odoo-backup.sh --restore /var/backups/odoo/mabase_2026-10-14.zip --db mabase_copie
sudo odoo-backup.sh --install-timer --times "09:00 16:00 23:00"    # sauvegardes automatiques
sudo odoo-backup.sh --uninstall-timer
```

Pour la restauration, lire d'abord le contrôle `--test-restore` : il prouve qu'une sauvegarde se restaure réellement.

## Configuration

`/etc/default/odoo-backup.conf` est créé au premier lancement, puis `~/.odoo-backup.conf` s'il existe. Clés : `DEST`, `FORMAT`, `DATABASES`, `ODOO_CONF`, `LANGUAGE`, `FILESTORE_DIR`, `PG_USER`, `KEEP_RECENT_DAYS`, `KEEP_DAILY`, `KEEP_WEEKLY`, `KEEP_MONTHLY`, `REMOTE`, `ENCRYPT_TO`, `TIMER_TIME` (une ou plusieurs heures `HH:MM`).

## Chiffrer la copie hors du serveur

Le serveur n'a que des clés publiques : il chiffre la copie, mais ne peut pas la relire. Les sauvegardes locales restent en clair (dossier 700) : `--test-restore` continue de fonctionner sans la clé privée.

1. Sur votre poste, **jamais sur le serveur**, créer deux paires de clés (une principale, une de secours) :
   ```bash
   age-keygen -o odoo-backup-1.key
   age-keygen -o odoo-backup-2.key
   ```
2. Garder les deux fichiers à deux endroits différents (gestionnaire de mots de passe, clé USB rangée ailleurs). **Sans l'une de ces clés, une copie chiffrée ne peut plus être lue.**
3. Dans `/etc/default/odoo-backup.conf`, mettre les deux clés publiques (`age1...`) :
   ```text
   ENCRYPT_TO=age1... age1...
   ```
4. Lancer `sudo odoo-backup.sh`, puis prouver sur votre poste que la copie se relit :
   ```bash
   age -d -i odoo-backup-1.key mabase_2026-12-08_023000.zip.age > mabase.zip && unzip -tq mabase.zip
   ```

Restaurer une copie chiffrée (apporter la clé le temps de la restauration, puis la retirer du serveur) :

```bash
sudo odoo-backup.sh --restore mabase_2026-12-08_023000.zip.age --identity odoo-backup-1.key --db mabase_copie
```

Les copies déjà envoyées en clair restent sur le serveur distant jusqu'à leur expiration normale (jusqu'à `KEEP_MONTHLY` mois). Les supprimer à la main une fois la copie chiffrée prouvée.

## Exemples d'utilisation

### Scénario 1 : vérifier que les sauvegardes fonctionnent

```bash
odoo-backup.sh --dry-run
sudo odoo-backup.sh --status
sudo odoo-backup.sh --test-restore
```

### Scénario 2 : sauvegarder une base avant une mise à jour

```bash
sudo odoo-backup.sh --db mabase
```

Ou directement avec la mise à jour : `sudo odoo-update-module.sh --backup` (voir [odoo-update-module.sh](09-odoo-update-module.md)).

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : une sauvegarde est une assurance. Ce programme fabrique, pour chaque base Odoo, une archive complète (base, fichiers joints et métadonnées) que la page *Gérer les bases de données* d'Odoo sait relire. Vous ne restaurez rien vous-même : votre rôle est de savoir qu'elles existent.

**Pas à pas** :

1. Voir ce qui serait sauvegardé, sans rien écrire :
   ```bash
   odoo-backup.sh --dry-run
   ```
2. Demander à l'administrateur l'état réel (dernière sauvegarde, copie hors du serveur) :
   ```bash
   sudo odoo-backup.sh --status
   ```
   Cette commande demande root ; sans root, demandez-la à l'administrateur.

**À retenir** : une sauvegarde qui reste uniquement sur le serveur ne protège pas contre la perte du serveur. Vérifiez que la ligne « copie distante » de `--status` est remplie.

### Administrateur Odoo (root)

**Mise en place automatique** :

```bash
sudo odoo-backup.sh --install-timer --times "09:00 16:00 23:00"
```

**Configuration à vérifier** dans `/etc/default/odoo-backup.conf` :

- `DEST` : dossier des sauvegardes (mode 700).
- `REMOTE=utilisateur@hôte:/chemin` : copie hors du serveur, avec `rsync`. Sans elle, une panne disque emporte la base et ses sauvegardes.
- `KEEP_RECENT_DAYS`, `KEEP_DAILY`, `KEEP_WEEKLY`, `KEEP_MONTHLY` : durée de conservation.

**Tester une restauration** : une sauvegarde qui n'a jamais été restaurée n'est pas prouvée. Faire le test une fois par mois :

```bash
sudo odoo-backup.sh --test-restore
```

Le programme restaure la dernière sauvegarde dans une base temporaire, la contrôle, puis la supprime.

**Restaurer pour de vrai** : la restauration n'écrase jamais une base existante. Elle se fait sous un nouveau nom, puis vous basculez :

```bash
sudo odoo-backup.sh --restore /var/backups/odoo/mabase_2026-10-14.zip --db mabase_copie
```

**Avant une mise à jour**, faire une sauvegarde manuelle nommée : `sudo odoo-backup.sh --db mabase`. Ou laisser `odoo-update-module.sh --backup` le faire.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
Usage : odoo-backup.sh [OPTION]...   (sans option : sauvegarder toutes les bases configurées ou détectées)

Options (par ordre alphabétique) :
  --anonymize                  anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons) par des pseudonymes stables ; clé ANONYMIZE
  --changelog                  affiche le journal des modifications
  -c, --config FILE            ce fichier de configuration SEUL (défaut : /etc/default/odoo-backup.conf, puis
                               ~/.odoo-backup.conf s'il existe ; la ligne de commande est prioritaire)
  --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte
  --db NAME                    une seule base (avec --restore : nom de la base créée)
  --dest DIR                   autre dossier des sauvegardes (DEST= dans la configuration)
  --dry-run                    montrer ce qui serait fait, sans rien écrire
  --format zip|tar.xz          format de l'archive (défaut : zip, importable par la page d'Odoo)
  -h, --help                   affiche cette aide et quitte
  --identity FILE              clé privée age qui déchiffre une copie .age (avec --restore) ; à apporter le temps de la restauration, jamais à laisser sur le serveur
  --install-timer              sauvegardes automatiques aux heures TIMER_TIME (systemd), une ou plusieurs fois par jour
  --lang LANG                  langue d'affichage : en ou fr (défaut : LANGUAGE du fichier de configuration, sinon LC_ALL / LC_MESSAGES / LANG)
  --list-db                    liste des bases : grosseur, filestore, création, dernière modification, dernière archive, utilisée par Odoo ou non (lecture seule)
  --menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --report-err                 afficher à la fin un rapport d'erreurs à copier-coller (programme, version, serveur,
                               échecs, avertissements) ; désactive couleurs et questions interactives
  --restore FILE               restaurer une archive .zip ou .tar.xz, ou sa copie chiffrée .age avec --identity (jamais d'écrasement : base ou filestore
                               existant = refus)
  --status                     sauvegardes présentes, âge de la dernière, timer, copie hors du serveur
  --test-restore               restaurer la dernière sauvegarde dans une base temporaire, contrôler, supprimer
  --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  --times "HH:MM ..."          heures des sauvegardes automatiques, une ou plusieurs par jour (ex. --times "09:00 16:00 23:00" ;
                               défaut : TIMER_TIME du fichier) — à utiliser avec --install-timer
  --uninstall-timer            retirer la sauvegarde automatique
  -v, --verbose                afficher chaque commande externe exécutée (psql, pg_dump, tar, rsync, systemctl)
  --version                    affiche la version et quitte

Configuration (/etc/default/odoo-backup.conf, créée au premier lancement, PUIS ~/.odoo-backup.conf s'il existe ; lue sans être
exécutée : seules les clés ci-dessous sont retenues ; --dest, --format et --db l'emportent sur les fichiers) :
  DEST=/var/backups/odoo        dossier des sauvegardes (droits 700)
  FORMAT=zip                    zip (importable par la page d'Odoo) ou tar.xz
  DATABASES=                    bases à sauvegarder, séparées par des espaces (vide : celles de l'Odoo en marche, puis db_name, sinon toutes)
  ODOO_CONF=                    configuration d'Odoo (vide : emplacements connus d'ERPLibre)
  LANGUAGE=auto                 langue d'affichage : en, fr ou auto (suivre LC_ALL / LANG)
  FILESTORE_DIR=                dossier contenant les filestores (vide : cherché à la première sauvegarde, puis écrit ici)
  PG_USER=postgres              compte système utilisé pour pg_dump (vide : l'utilisateur courant)
  KEEP_RECENT_DAYS=2            garder TOUTES les sauvegardes des N derniers jours (utile avec plusieurs sauvegardes par jour)
  KEEP_DAILY=7 KEEP_WEEKLY=4 KEEP_MONTHLY=6   rétention : ensuite la dernière de chaque jour, semaine ISO, mois
  REMOTE=                       copie rsync facultative, ex. root@serveur-de-sauvegarde.exemple:/srv/sauvegardes/odoo
  ENCRYPT_TO=                   clés publiques age (age1...), séparées par des espaces : la copie REMOTE est chiffrée (.age) ; vide : copie en clair
  TIMER_TIME=02:30              heures de la sauvegarde automatique : une ou plusieurs HH:MM (ex. TIMER_TIME=09:00 16:00 23:00)
```
<!-- AIDE:FIN -->
