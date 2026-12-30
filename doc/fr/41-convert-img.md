# convert-img.sh - conversion d'images (.heic en JPEG ou en PNG)

Convertit toutes les photos `.heic` (iPhone, iPad) d'un dossier et de ses sous-dossiers. **Les originaux ne sont jamais modifiés ni supprimés.**

- **Conservé** : date de prise de vue, appareil, position GPS, profil de couleur, orientation, date du fichier.
- **Perdu** : ce que le JPEG et le PNG ne savent pas garder, comme l'effet HDR et la carte de profondeur d'Apple.
- **Relance sans risque** : une image déjà présente est ignorée, sauf avec `--force`.

> **Droits** : aucun droit particulier. En root, les images gardent le propriétaire de la photo.

## Sommaire

- [Pour commencer](#pour-commencer)
- [Qualité](#qualité)
- [Logiciels nécessaires](#logiciels-nécessaires)
- [Configuration](#configuration)
- [Toutes les options](#toutes-les-options)

## Pour commencer

```bash
convert-img.sh --dry-run ~/Photos                    # montre les photos à convertir, n'écrit rien
convert-img.sh ~/Photos                              # JPEG, qualité 95, à côté des originaux
convert-img.sh --format png ~/Photos                 # PNG
convert-img.sh --output-dir ~/Converties ~/Photos    # dans un autre dossier, avec les mêmes sous-dossiers
```

## Qualité

- **JPEG** : qualité 95 par défaut (`--quality`, clé `QUALITY`), couleurs sans réduction (4:4:4).
- **PNG** : aucune perte après le décodage, mais des fichiers beaucoup plus gros.

## Logiciels nécessaires

ImageMagick (`imagemagick`) et le décodeur HEVC de libheif (`libheif-plugin-libde265` sur Ubuntu 24.04 et Debian 13, inclus dans libheif sur les versions plus anciennes). Le programme les vérifie au démarrage : en root dans un terminal, il propose de les installer ; sinon, il affiche la commande.

## Configuration

`/etc/default/convert-img.conf` (créé au premier lancement en root), puis `~/.convert-img.conf` : le dernier l'emporte, et la ligne de commande est prioritaire. Clés principales : `FORMAT`, `QUALITY`, `OUTPUT_FOLDER`.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
Usage : convert-img.sh [OPTION]... [CHEMIN]...
Convertit en JPEG ou en PNG les photos .heic d'un dossier et de ses sous-dossiers. Les originaux ne sont jamais modifiés.
CHEMIN : dossier ou fichier .heic (défaut : le dossier courant).

Options (par ordre alphabétique) :
  --changelog              affiche le journal des modifications de ce programme
  -c, --config FILE        ce fichier de configuration SEUL (défaut : /etc/default/convert-img.conf, puis ~/.convert-img.conf)
  --config-merge           réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs, puis quitte
  --dry-run                montre ce qui serait converti, n'écrit rien
  --force                  remplace les images déjà présentes (clé FORCE)
  --format FORMAT          jpg ou png (actuel : jpg ; clé FORMAT)
  -h, --help               affiche cette aide et quitte
  --jobs N                 photos converties en même temps, 0 = une par processeur (actuel : 0 ; clé JOBS)
  --lang LANG              langue des messages : fr ou en (clé LANGUAGE)
  --menu                   menu interactif des opérations courantes (terminal requis)
  --output-dir FOLDER      écrit les images dans ce dossier, avec les mêmes sous-dossiers (clé OUTPUT_FOLDER ; défaut : à côté des originaux)
  --quality N              qualité du JPEG, de 1 à 100 (actuelle : 95 ; clé QUALITY)
  --report-err             rapport d'erreurs à copier-coller à la fin
  --theme N                thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (clé THEME)
  -v, --verbose            affiche chaque commande de conversion lancée (clé VERBOSE)
  --version                affiche la version et quitte

Configuration : /etc/default/convert-img.conf (créé au premier lancement en root), puis ~/.convert-img.conf ; la ligne de commande est prioritaire.
Codes de sortie : 0 tout est converti ou déjà présent ; 1 au moins une erreur ; 2 erreur d'usage ou logiciel manquant.
```
<!-- AIDE:FIN -->
