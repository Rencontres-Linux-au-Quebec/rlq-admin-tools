# odoo-update-module.sh - mise à jour contrôlée de modules Odoo

Met à jour des modules Odoo (`rlq_*` par défaut) de façon sûre : décompresse au besoin une archive de modules, **vérifie que le site est calme**, arrête le service, exécute la mise à jour sous le compte du service avec une durée maximale, **redémarre** le service, attend qu'il réponde, puis préchauffe le cache.

> **Droits** : un utilisateur ordinaire peut lancer `--dry-run` (simulation, rien n'est arrêté). La mise à jour réelle, `--update-list`, `--remove-missing` et les redémarrages demandent root (rôle `rlq-admin-all`).

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Le site doit être calme](#le-site-doit-être-calme)
- [Options avancées (root)](#options-avancées-root)
- [Retour arrière](#retour-arrière)
- [Liste des applications](#liste-des-applications)
- [Configuration](#configuration)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
odoo-update-module.sh --dry-run                   # service, base, modules et commandes : rien n'est arrêté ni écrit
odoo-update-module.sh --dry-run --zip rlq_module_a.zip   # la même simulation avec une archive précise
odoo-update-module.sh --help
```

## Le site doit être calme

Avant d'arrêter Odoo, le programme vérifie l'activité : visiteurs connectés, écritures HTTP, sessions et verrous de la base. Si le site est occupé, il attend (contrôle toutes les 30 secondes) pendant `--wait-sec` secondes (défaut : les délais selon le profil), puis **annule** la mise à jour sans rien arrêter. Il indique alors qui il attend : les adresses actives, les utilisateurs d'Odoo derrière elles, et le nombre de requêtes.

- Les utilisateurs **connectés** ne sont jamais coupés : leur activité récente retarde la mise à jour.
- Les visiteurs anonymes qui ne font que lire ne la retardent pas.
- `--check-activity` affiche l'état du site maintenant, sans rien changer.
- `--force-busy` fait la mise à jour quand même : à éviter en production.

## Options avancées (root)

```bash
sudo odoo-update-module.sh --backup --zip ~/Téléchargements --addons-dir /opt/odoo/addons   # sauvegarde, puis mise à jour
sudo odoo-update-module.sh --module 'rlq_*' --module website_x --timeout 3600
sudo odoo-update-module.sh --restart-only         # redémarre Odoo sans mettre à jour de module
sudo odoo-update-module.sh --update-list          # met à jour la liste des applications, sans arrêter Odoo
sudo odoo-update-module.sh --remove-missing --yes # retire de la base les modules dont le code n'est plus sur le disque
```

- `--backup` lance d'abord `odoo-backup.sh` ; si la sauvegarde échoue, tout est annulé et rien n'est arrêté.
- `--zip` accepte un fichier ou un dossier (la plus récente est prise). Plusieurs archives sont décompressées dans l'ordre ; un module ne peut être que dans une seule.
- Plusieurs versions d'un même module : si le dossier de l'archive contient des versions plus anciennes, le programme les affiche et demande `[o/N]` s'il faut les effacer. Elles ne sont effacées qu'après une mise à jour réussie. Sans terminal, avec `--yes`, avec `--dry-run` ou sans réponse en 60 secondes, rien n'est effacé. Avec `--zip *.zip` sur un terminal, seule la version la plus récente de chaque module est utilisée ; sans terminal, deux versions du même module sont refusées.
- Une archive n'est proposée que si tous ses modules existent en version strictement plus récente dans l'archive utilisée (version du manifeste, et non date du fichier).
- Un Odoo lancé à la main arrête le programme, sauf avec `--force` (il est alors ignoré, pas arrêté).

## Retour arrière

Après une mise à jour en échec, un démarrage raté ou des erreurs dans le journal d'Odoo, les dossiers des modules sont remis dans leur version précédente, mis à jour de nouveau, et Odoo redémarre. Sur un terminal, une question est posée d'abord (Entrée = oui). Sans personne devant (cron, systemd), la remise se fait automatiquement. `--no-rollback` l'interdit.

Avant tout changement, les dossiers des modules sont copiés en `.tar.gz` dans `/var/backups/odoo-update-module` (les 10 dernières sont gardées).

## Installer les modules nouveaux

Un module des motifs (`rlq_*` par défaut) qui n'est pas encore installé dans la base est **installé** pendant la même opération, après la mise à jour des autres modules. Avant l'installation, le programme vérifie que toutes ses dépendances sont connues de la base ou présentes dans `addons_path` avec un manifeste installable. Si une dépendance manque, le module est laissé de côté et le programme indique laquelle.

- L'installation a sa propre commande et son propre journal (`...-installation.log`).
- Elle n'est jamais annulée par le retour arrière. Si elle échoue, les modules déjà mis à jour restent en service, le programme se termine avec le code 1 et indique le journal à lire.
- `--i18n-overwrite` n'est transmis qu'à la mise à jour : un nouveau module n'a pas encore de traduction à remplacer.
- `--no-install` (clé `INSTALL_MISSING=non`) interdit l'installation : seuls les modules déjà installés sont mis à jour.

## Liste des applications

`--update-list` fait ce que fait le bouton *Mettre à jour la liste des applications* d'Odoo, **sans arrêter Odoo**. Il affiche ensuite les modules non installés dont le code n'est plus sur le disque : leur icône répond 404 dans le menu Applications. `--remove-missing` les retire de la base, après une confirmation.

## Exemples d'utilisation

### Scénario 1 : mettre à jour les modules `rlq_*` à partir d'une archive

```bash
odoo-update-module.sh --dry-run --zip ~/Téléchargements
sudo odoo-update-module.sh --backup --zip ~/Téléchargements
```

### Scénario 2 : redémarrer Odoo après un changement de configuration

```bash
sudo odoo-update-module.sh --restart-only
```

### Scénario 3 : après une mise à jour, vérifier les journaux

Le journal de la mise à jour est gardé `LOG_KEEP_DAYS` jours ; son chemin est affiché à la fin. Une mise à jour réussie suivie d'un préchauffage propre est le vrai signe de réussite.

## Configuration

Fichier : `/etc/default/odoo-update-module.conf`, puis `~/.odoo-update-module.conf`. Clés principales : `ADDONS_DIR`, `BACKUP`, `MODULES`, `ZIP`, `ROLLBACK`, `WARMUP`, `TIMEOUT` (1800 secondes), `VISITOR_WINDOW` (5 minutes), `WAIT_SEC`, `FORCE_BUSY`, `LANGUAGE`.

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : mettre à jour les modules Odoo sans interrompre les personnes connectées et avec un retour arrière possible. Vous ne faites rien d'autre qu'observer et prévenir.

**Pas à pas** :

1. Simuler la mise à jour, sans rien arrêter :
   ```bash
   odoo-update-module.sh --dry-run --zip ~/Téléchargements
   ```
2. Lire la liste des modules qui seraient mis à jour et les commandes prévues.
3. Vérifier l'activité du site (sans rien changer) :
   ```bash
   odoo-update-module.sh --check-activity
   ```

**Ce que le programme fait avant d'arrêter Odoo** : il attend que le site soit calme. Si des personnes sont connectées, il attend jusqu'à `--wait-sec` secondes (ou les délais selon le profil) puis annule, sans avoir rien arrêté.

### Administrateur Odoo (root)

**Procédure complète** :

```bash
odoo-update-module.sh --dry-run --zip ~/Téléchargements                 # 1. simulation
sudo odoo-update-module.sh --backup --zip ~/Téléchargements --addons-dir /opt/odoo/addons   # 2. sauvegarde puis mise à jour
```

Étapes automatiques : vérification du calme, sauvegarde (avec `--backup`, annulée en cas d'échec), copie des modules en `.tar.gz` dans `/var/backups/odoo-update-module`, arrêt d'Odoo, mise à jour, redémarrage, attente qu'il réponde, préchauffage du cache.

**Retour arrière** : si la mise à jour échoue, le programme remet les dossiers des modules dans leur version précédente et redémarre Odoo. Sur un terminal, il demande d'abord confirmation (Entrée = oui). Sans personne devant (cron, systemd), il le fait seul. `--no-rollback` l'interdit.

**Les commandes utiles** :

- `--restart-only` : redémarrer Odoo sans mettre à jour (après un changement de configuration).
- `--stop-only` : arrêter Odoo proprement sans le redémarrer, par exemple juste avant d'arrêter le conteneur.
- `--stop-postgresql` : comme `--stop-only`, et arrête aussi PostgreSQL après Odoo (pour un arrêt propre avant l'arrêt du conteneur).
- `--update-list` : mettre à jour la liste des applications, sans arrêter Odoo.
- `--remove-missing --yes` : retirer de la base les modules dont le code n'est plus sur le disque (icônes en 404 dans le menu).

**Vérifier le succès** : le préchauffage qui se termine proprement et les pages qui répondent sont le vrai signe de réussite. Gardez le chemin du journal affiché à la fin.

**À éviter** : `--force-busy` fait la mise à jour même si le site est occupé. Réservé aux cas d'urgence, jamais en production un jour de rencontre.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
Usage : odoo-update-module.sh [OPTION]...   (sans option : mettre à jour les modules rlq_* de la base du service, puis redémarrer)

Options (par ordre alphabétique) :
  --addons-dir DIR             dossier où décompresser l'archive .zip des modules (souvent un dossier d'addons) ; défaut : ADDONS_DIR, sinon le dossier de
                               addons_path qui contient déjà ces modules
  --anonymize                  anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons) par des pseudonymes stables ; clé ANONYMIZE
  --backup                     sauvegarder la base avant (odoo-backup.sh --db BASE) ; échec = abandon, rien n'est arrêté
  --busy-visitors N            sans effet depuis 1.39 : tout utilisateur connecté actif retarde la mise à jour ; conservé pour compatibilité (BUSY_VISITORS)
  --changelog                  affiche le journal des modifications
  --check-activity             état du site maintenant (visiteurs, écritures HTTP, base PostgreSQL) sans rien changer : 0 = calme, 3 = occupé
  -c, --config FILE            ce fichier de configuration SEUL (défaut : /etc/default/odoo-update-module.conf, puis
                               ~/.odoo-update-module.conf s'il existe ; la ligne de commande est prioritaire)
  --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte
  --db NAME                    base à mettre à jour (défaut : « -d » de la commande du service, sinon db_name d'Odoo)
  --dry-run                    montrer ce qui serait fait (service, base, modules, commandes), sans rien arrêter ni écrire
  --force                      continuer malgré un Odoo lancé à la main (il est alors ignoré, pas arrêté)
  --force-busy                 conservée pour compatibilité : les lectures seules ne bloquent jamais la mise à jour, les écritures la bloquent toujours (même avec cette option) ; FORCE_BUSY
  -h, --help                   affiche cette aide et quitte
  --i18n-overwrite             remplacer les traductions déjà chargées dans la base par celles des fichiers .po des modules (option --i18n-overwrite d'Odoo) ;
                               sans elle, une traduction déjà chargée est gardée même si le module la corrige
  --lang LANG                  langue d'affichage : en ou fr (défaut : LANGUAGE du fichier de configuration, sinon LC_ALL / LC_MESSAGES / LANG)
  --menu   menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --module PATTERN             module à mettre à jour ; motif accepté (« rlq_* »), option répétable (défaut : MODULES, soit rlq_*)
  --no-install                 ne jamais installer un module des motifs qui n'est pas encore dans la base (clé INSTALL_MISSING=non) ; sinon il est installé après la mise à jour des autres (voir « Installer les modules nouveaux »)
  --no-rollback                jamais de retour arrière automatique (clé ROLLBACK=non) ; sinon, après des erreurs (mise à jour, démarrage, journal du service),
                               les modules sont remis dans leur version d'avant (copie prise avant la décompression), mis à jour de nouveau, et Odoo redémarré
  --no-warmup                  ne pas préchauffer le cache d'Odoo après le redémarrage (clé WARMUP=non) ; sinon odoo-warmup.py charge les pages publiques,
                               les derniers événements et sondages, les écrans d'administration (réglages : /etc/default/odoo-warmup.conf)
  --odoo-conf FILE             configuration d'Odoo (défaut : ODOO_CONF, sinon config.conf du dossier du service, sinon emplacements connus)
  --remove-missing             comme --update-list, puis RETIRE de la base les modules non installés dont le code n'est plus sur le disque (leur
                               icône répond 404 dans le menu Applications) ; confirmation [o/N] sur un terminal, --yes sinon ; un module installé n'est jamais retiré
  --report-err                 afficher à la fin un rapport d'erreurs à copier-coller (programme, version, serveur,
                               échecs, avertissements) ; désactive couleurs et questions interactives
  --restart-only               redémarrer Odoo SANS mettre à jour de modules : attente d'un site calme, arrêt, démarrage, première réponse,
                               préchauffage, contrôle du journal, durées (changement de odoo.conf ou de run.sh, TMPDIR...)
  --restart-postgresql         comme --restart-only, et redémarre aussi PostgreSQL entre l'arrêt et le démarrage d'Odoo (réglage qui l'exige,
                               p. ex. shared_preload_libraries) ; attend qu'il accepte les connexions avant de relancer Odoo
  --service NAME               service systemd d'Odoo (défaut : SERVICE, sinon détection automatique : erplibre* ou odoo*)
  --stop-only                  arrêter Odoo proprement SANS le redémarrer (après l'attente d'un site calme) : utile juste avant d'arrêter le conteneur ou le serveur ; aucun module n'est touché
  --stop-postgresql            comme --stop-only, et arrête aussi PostgreSQL après Odoo (service PG_SERVICE) ; rien n'est redémarré : pour un arrêt propre avant l'arrêt du conteneur ou du serveur
  --install-service           installer le service systemd d'arrêt propre (odoo-wait-low-activity.service) : attend un site calme avant l'arrêt du système ; systemd arrête ensuite Odoo, puis PostgreSQL ; nginx reste démarré jusqu'à l'arrêt d'Odoo (drop-in erplibre.service.d, After=nginx.service) ; --dry-run affiche l'unité sans l'écrire ; confirmation demandée (--yes : sans question)
  --uninstall-service             désactiver et supprimer le service d'arrêt propre (odoo-wait-low-activity.service) écrit par --install-service ; confirmation demandée (--yes : sans question)
  --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  --timeout SECONDS            durée maximale de la mise à jour (défaut : TIMEOUT, soit 1800)
  --update-list                mettre à jour la liste des applications d'Odoo (comme Applications > Mettre à jour la liste des applications), SANS
                               arrêter Odoo : « odoo shell » sous le compte du service ; affiche les modules non installés dont le code n'est plus sur le disque
  --user NAME                  compte sous lequel la mise à jour s'exécute (défaut : User= du service)
  -v, --verbose                afficher chaque commande externe exécutée (systemctl, runuser, odoo, ss)
  --version                    affiche la version et quitte
  --visitor-window MIN         fenêtre de comptage des visiteurs actifs, en minutes (défaut : VISITOR_WINDOW, soit 5)
  --wait-sec N                 attente maximale d'un site calme, en secondes (WAIT_SEC) : avec --check-activity, attend au plus N s que le site se calme ; à la mise à jour ou au redémarrage, remplace les délais selon le profil ; 0 = un seul contrôle
  --yes                        confirme --remove-missing sans question (sans terminal : obligatoire)
  --zip FILE                   archive .zip des modules à décompresser avant la mise à jour (fichier, ou dossier : la plus récente) ; option répétable :
                               plusieurs archives, décompressées dans l'ordre ; un module ne peut être que dans une seule ; défaut : ZIP, sinon la plus
                               récente « MODULE*.zip » du dossier courant ; « non » : ne rien décompresser ; s'il y a des versions plus anciennes des
                               mêmes modules dans le dossier, propose de les effacer après une mise à jour réussie (question [o/N], jamais avec --yes)

Configuration (/etc/default/odoo-update-module.conf, créée au premier lancement, PUIS ~/.odoo-update-module.conf s'il existe ; lue sans être
exécutée ; la ligne de commande l'emporte sur les fichiers) :
  ADDONS_DIR=                   dossier de décompression de l'archive .zip (vide : celui de addons_path qui contient déjà les modules)
  BACKUP=non                    sauvegarder avant (oui / non)
  BUSY_VISITORS=3               sans effet depuis 1.39 (tout utilisateur connecté actif retarde la mise à jour) ; conservé pour compatibilité
  VISITOR_WINDOW=5              fenêtre de comptage des visiteurs actifs, en minutes
  COMMAND=                      commande d'Odoo (vide : ./odoo_bin.sh du dossier du service, sinon odoo-bin)
  DATABASE=                     base (vide : « -d » du service, sinon db_name d'Odoo)
  LANGUAGE=auto                 langue d'affichage : en, fr ou auto (suivre LC_ALL / LANG)
  MODULES=rlq_*                 modules à mettre à jour, séparés par des espaces (motifs acceptés)
  MODULES_BACKUP_DIR=/var/backups/odoo-update-module   copies des modules AVANT la mise à jour (.tar.gz, les 10 dernières gardées) : base du retour arrière
  ODOO_CONF=                    configuration d'Odoo (vide : config.conf du dossier du service, sinon emplacements connus)
  ODOO_DIR=                     dossier d'Odoo (vide : WorkingDirectory= du service)
  ROLLBACK=oui                  retour arrière des modules après des erreurs (oui / non) ; question sur un terminal, automatique sinon
  RUN_USER=                     compte de la mise à jour (vide : User= du service)
  SERVICE=                      service systemd d'Odoo (vide : détection automatique parmi erplibre* et odoo*, sinon erplibre_erplibre.service)
  ZIP=                          archive(s) .zip des modules (fichier ou dossier, plusieurs séparés par des espaces ; vide : « MODULE*.zip » le plus récent du dossier courant ; non : aucune)
  WARMUP=oui                    préchauffer le cache d'Odoo après le redémarrage (odoo-warmup.py) ; non = comme --no-warmup
  TIMEOUT=1800                  durée maximale de la mise à jour, en secondes
  WAIT=90                       attente maximale du démarrage (service actif, puis port à l'écoute), en secondes
  PG_SERVICE=postgresql         service systemd de PostgreSQL redémarré par --restart-postgresql
  WAIT_SEC=                     attente maximale d'un site calme, en secondes (vide : délais selon le profil ci-dessous ; 0 = un seul contrôle)
  WAIT_CONNECTED=60             attente maximale, en minutes, si un utilisateur connecté est actif
  WAIT_CONNECTED_LOW=3          idem si l'activité est faible (moins de LOW_REQUESTS requêtes)
  WAIT_ANONYMOUS=30             attente maximale, en minutes, si seuls des visiteurs non connectés sont actifs
  WAIT_ANONYMOUS_LOW=2          idem si l'activité est faible
  LIGHT_WRITES=                 écritures HTTP légères en plus (expression régulière des adresses, sans le « / » du début) : comme les visiteurs, elles n'annulent pas la mise à jour
  LIGHT_WRITES_WAIT=oui         une écriture légère (discussion, présence) retarde la mise à jour ; si elle continue, la mise à jour est annulée (oui / non ; non : simple note)
  READ_REQUESTS=                requêtes POST en lecture seule en plus (expression régulière des adresses, sans le « / » du début) : ignorées, elles ne retardent ni n'annulent la mise à jour
  LOW_REQUESTS=10               activité faible : moins de N requêtes (hors robots) dans la fenêtre VISITOR_WINDOW
  CONNECTED_WINDOW=15           un utilisateur connecté compte s'il a été actif dans les N dernières minutes (session encore valide ignorée)
  FORCE_BUSY=non                mettre à jour quand même si le site reste occupé (défaut : non : la mise à jour est annulée)
  WRITE_GRACE=60                une écriture de l'administration d'Odoo (call_kw) terminée depuis plus de N secondes ne bloque plus, sauf si un formulaire
                               est de nouveau en cours de modification (onchange après elle) ; 0 = toute écriture des 5 dernières minutes bloque (comme avant)
```
<!-- AIDE:FIN -->
