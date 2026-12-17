# odoo-warmup.py - préchauffer les caches d'Odoo après un redémarrage

Après un redémarrage, les premiers visiteurs paient la compilation des assets, le chargement des registres et le rendu des pages. Ce programme charge à l'avance les pages publiques (dans chaque langue du site), les pages liées et les assets, puis, avec un identifiant d'administration, le client web, les menus et les principaux modèles. Il répète les appels d'administration en parallèle, car Odoo à plusieurs workers ne préchauffe qu'un processus par requête.

> **Droits** : un utilisateur ordinaire peut lancer le préchauffage (il ne fait que des requêtes HTTP). Écrire `/etc/default/odoo-warmup-pages.conf` et installer le service systemd demandent root ; sinon, les fichiers sont créés dans le dossier personnel.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Préchauffage de l'administration](#préchauffage-de-ladministration)
- [Plusieurs workers](#plusieurs-workers)
- [Options avancées (root)](#options-avancées-root)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
odoo-warmup.py                                        # préchauffe http://127.0.0.1:8069 (contourne nginx)
odoo-warmup.py --wait 300 --latest 5 --links 6 --site-languages fr,en
odoo-warmup.py --help
```

## Préchauffage de l'administration

Pour aller plus loin que les pages publiques, créer un utilisateur Odoo dédié et une clé d'API, enregistrée dans un fichier de droits 0600. Renseigner `LOGIN`, `KEY_FILE` et `DB` dans `/etc/default/odoo-warmup.conf`. Sans eux, seules les pages publiques sont préchauffées.

Les pages publiques supplémentaires se listent une par ligne dans `/etc/default/odoo-warmup-pages.conf` (créé au premier lancement).

## Plusieurs workers

Odoo compile les gabarits d'une page dans chaque worker, la première fois que ce worker la montre. Le programme demande donc les mêmes pages à plusieurs files en parallèle, chacune avec sa propre session (`--worker-lanes`). Par défaut, il y a une file pour deux workers : les autres restent libres pour les visiteurs qui arrivent. `0` désactive cette étape.

Avec le module serveur `rlq_preload_statics`, le processus principal d'Odoo dresse la liste des fichiers statiques avant de lancer les workers. Sans ce module, chaque fichier statique est demandé deux fois par worker.

Chaque préchauffage est noté dans `/var/lib/odoo-warmup/runs`. `app-log-live.py` résume ces requêtes en une ligne.

## Options avancées (root)

```bash
sudo odoo-warmup.py --install-service --service erplibre.service   # préchauffer après chaque démarrage de l'unité
sudo odoo-warmup.py --uninstall-service
```

- `--delay SECONDS` (avec `--install-service`) : attendre ce délai après le démarrage d'Odoo, 120 secondes par défaut.
- `--start-timeout SECONDS` (avec `--install-service`) : `TimeoutStartSec` de l'unité de préchauffage, écrit dans un drop-in (`odoo-warmup-NOM.service.d/start-timeout.conf`). Il doit être au moins égal à `--wait` plus le délai ; à utiliser avec un `--wait` long, par exemple après un redémarrage de l'hôte.

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : après un redémarrage d'Odoo, les premiers visiteurs attendent longtemps (compilation des pages, chargement des fichiers). Ce programme demande à l'avance les pages publiques pour que le site soit rapide dès l'ouverture. Il ne fait que des requêtes HTTP : aucun risque pour les données.

**Pas à pas** :

1. Après un redémarrage, lancer le préchauffage :
   ```bash
   odoo-warmup.py
   ```
2. Pour un préchauffage plus complet, dans toutes les langues du site :
   ```bash
   odoo-warmup.py --wait 300 --latest 5 --links 6 --site-languages fr,en
   ```
3. Vérifier que le site répond ensuite (`app-health-check.py --target external`).

### Administrateur Odoo (root)

**Préchauffer l'administration** : créer un utilisateur Odoo dédié et une clé d'API, enregistrée dans un fichier de droits 0600. Renseigner `LOGIN`, `KEY_FILE` et `DB` dans `/etc/default/odoo-warmup.conf`. Sans cela, seules les pages publiques sont préchauffées.

**Ajouter des pages publiques** : une par ligne dans `/etc/default/odoo-warmup-pages.conf`.

**Lancer automatiquement après chaque démarrage** :

```bash
sudo odoo-warmup.py --install-service --service erplibre.service --delay 120
```

`--delay` attend 120 secondes après le démarrage d'Odoo, le temps qu'il soit prêt. Pour retirer : `sudo odoo-warmup.py --uninstall-service`.

**Plusieurs workers** : Odoo compile les gabarits dans chaque worker la première fois qu'il les affiche. Le programme demande donc les mêmes pages à plusieurs files en parallèle, avec une file pour deux workers, pour laisser les autres libres. `--worker-lanes 0` désactive cette étape.

**Module serveur `rlq_preload_statics`** : avec ce module, le processus principal d'Odoo prépare la liste des fichiers statiques avant de lancer les workers. Sans lui, chaque fichier statique est demandé deux fois par worker.

**Où voir les résultats** : chaque préchauffage est noté dans `/var/lib/odoo-warmup/runs`. `app-log-live.py` en résume les requêtes sur une ligne.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : odoo-warmup.py [--anonymize] [--changelog] [-c FILE] [--config-merge] [--db NAME]
                      [--delay SECONDS] [-h] [--lang LANG] [--latest N] [--links N] [--menu]
                      [--pages-file FILE] [--profile SECONDS] [--repeat N] [--report-err]
                      [--service UNIT] [--site-languages LIST] [--install-service]
                      [--uninstall-service] [--theme N] [--url URL] [-v] [--version] [--wait SECONDS]
                      [--worker-lanes N]

Préchauffe le cache d'Odoo (pages publiques, assets, écrans d'administration) après un
redémarrage.

options :
  --anonymize           Anonymise ce qui est affiché (adresses IP, courriels, identifiants,
                        jetons) par des pseudonymes stables ; clé ANONYMIZE
  --changelog           Affiche le journal des modifications
  -c, --config FILE     Ce fichier de configuration SEUL (défaut : /etc/default/odoo-warmup.conf,
                        puis ~/.odoo-warmup.conf ; clés URL, HOST, DB, LOGIN, KEY_FILE, PAGES,
                        PAGES_FILE, LANGS, MODELS, REPEAT, WAIT, SERVICE, LANGUAGE)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --db NAME             Base Odoo pour l'administration (obligatoire avec LOGIN si Odoo a
                        plusieurs bases)
  --delay SECONDS       With --install-service: seconds après the start of the Odoo unit before le
                        préchauffage s'exécute (default: 120); reinstall to change it
  -h, --help            affiche cette aide et quitte
  --lang LANG           Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --latest N            Préchauffe aussi les pages publiques des N derniers événements et
                        sondages, lus avec la session d'administration (défaut : 5 ; 0 : aucun).
                        Clé LATEST
  --links N             Charge aussi N pages liées trouvées dans les pages publiques (fiches
                        d'événements, sondages…) (défaut : 6 ; 0 : aucune). Clé LINKS
  --menu                menu interactif des opérations courantes (dialog si installé ; terminal
                        requis)
  --pages-file FILE     Fichier des pages publiques supplémentaires, un chemin par ligne (défaut :
                        /etc/default/odoo-warmup-pages.conf, créé au premier lancement). Clé
                        PAGES_FILE
  --profile SECONDS     Échantillonne le Python des processus d'Odoo pendant le préchauffage,
                        SECONDES durant, avec py-spy, installé s'il manque (défaut : 60 ; 0 :
                        aucun ; root). Clé PROFILE
  --repeat N            Passages en parallèle de chaque appel d'administration (défaut : 4) :
                        touche plusieurs processus d'Odoo
  --report-err          Afficher à la fin un rapport d'erreurs à copier-coller (programme,
                        version, serveur, échecs, avertissements)
  --service UNIT        Unité systemd d'Odoo pour --install-service et --uninstall-service (défaut :
                        the unit that runs the Odoo Python process, else SERVICE of the
                        configuration)
  --site-languages LIST
                        Langues du site préchauffées pour chaque page publique, séparées par des
                        virgules (défaut : fr,en,es ; aucune : aucune). Clé LANGS
  --install-service     Installe une unité séparée qui lance le préchauffage après chaque
                        démarrage de l'unité d'Odoo (root ; un ancien fichier .d est retiré)
  --uninstall-service      Retirer l'unité de préchauffage installée par --install-service (et un
                        ancien fichier .d)
  --theme N             Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond
                        sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond
                        clair, contraste élevé (THEME dans le fichier de configuration ou dans
                        app-default.conf)
  --url URL             Adresse d'Odoo (défaut : détection automatique à partir du fichier de
                        configuration d'Odoo et des processus Odoo en écoute, puis
                        http://127.0.0.1:8069 ; sans passer par nginx)
  -v, --verbose         Affiche chaque commande externe exécutée
  --version             affiche la version et quitte
  --wait SECONDS        Attend qu'Odoo réponde pendant 20 secondes au plus (défaut) avant de
                        préchauffer
  --worker-lanes N      Files en parallèle qui redemandent les pages, pour que plusieurs workers
                        les compilent (défaut : la moitié des workers d'Odoo ; 0 : aucune). Clé
                        WORKER_LANES
```
<!-- AIDE:FIN -->
