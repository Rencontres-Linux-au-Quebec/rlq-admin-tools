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
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
odoo-update-module.sh --dry-run                   # service, base, modules et commandes : rien n'est arrêté ni écrit
odoo-update-module.sh --dry-run --zip rlq_module_a.zip   # la même simulation avec une archive précise
odoo-update-module.sh --help
```

## Le site doit être calme

Avant d'arrêter Odoo, le programme vérifie l'activité : visiteurs connectés, écritures HTTP, sessions et verrous de la base. Si le site est occupé, il attend (contrôle toutes les 30 secondes) pendant `--wait-quiet` minutes, puis **annule** la mise à jour sans rien arrêter. Il indique alors qui il attend : les adresses actives, les utilisateurs d'Odoo derrière elles, et le nombre de requêtes.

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
- Un Odoo lancé à la main arrête le programme, sauf avec `--force` (il est alors ignoré, pas arrêté).

## Retour arrière

Après une mise à jour en échec, un démarrage raté ou des erreurs dans le journal d'Odoo, les dossiers des modules sont remis dans leur version précédente, mis à jour de nouveau, et Odoo redémarre. Sur un terminal, une question est posée d'abord (Entrée = oui). Sans personne devant (cron, systemd), la remise se fait automatiquement. `--no-rollback` l'interdit.

Avant tout changement, les dossiers des modules sont copiés en `.tar.gz` dans `/var/backups/odoo-update-module` (les 10 dernières sont gardées).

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

Fichier : `/etc/default/odoo-update-module.conf`, puis `~/.odoo-update-module.conf`. Clés principales : `ADDONS_DIR`, `BACKUP`, `MODULES`, `ZIP`, `ROLLBACK`, `WARMUP`, `TIMEOUT` (1800 secondes), `VISITOR_WINDOW` (5 minutes), `WAIT_QUIET`, `FORCE_BUSY`, `LANGUAGE`.

## Toutes les options

{{HELP}}
