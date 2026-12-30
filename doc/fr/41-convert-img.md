# convert-img.sh - conversion, taille et nom des images

Convertit des images `.heic` (iPhone, iPad), `.jpg`, `.png` et `.webp` en JPEG, en PNG ou en WebP, une par une ou par dossier (sous-dossiers compris). Peut aussi les redimensionner et les renommer selon leur date. **Les originaux ne sont jamais modifiés** ; `--rename` change seulement leur nom.

- **Conservé** : date de prise de vue, appareil, position GPS, profil de couleur, orientation, date du fichier.
- **Perdu** : l'effet HDR et la carte de profondeur d'Apple ; la transparence dans un JPEG (fond blanc).
- **Relance sans risque** : une image déjà présente est ignorée, sauf avec `--force`.

> **Droits** : aucun droit particulier. En root, les images gardent le propriétaire de la photo.

## Sommaire

- [Convertir](#convertir)
- [Redimensionner](#redimensionner)
- [Date dans le nom](#date-dans-le-nom)
- [Logiciels nécessaires](#logiciels-nécessaires)
- [Configuration](#configuration)
- [Toutes les options](#toutes-les-options)

## Convertir

```bash
convert-img.sh ~/Photos                              # tous les .heic en JPEG, qualité 95
convert-img.sh --from png --format webp ~/Images     # tous les .png en WebP
convert-img.sh logo.png logo.webp                    # une image, avec le nom voulu
convert-img.sh --output-dir ~/Converties ~/Photos    # dans un autre dossier, avec les mêmes sous-dossiers
```

Dans un dossier, seuls les `.heic` sont lus par défaut ; `--from` choisit d'autres types (`--from png,jpg`, `--from all`). Une image nommée directement est toujours lue.

## Redimensionner

```bash
convert-img.sh --resize 1200x627 banniere.png        # banniere.1200x627.png
convert-img.sh --resize 1200x banniere.png           # banniere.1200x.png : largeur 1200, hauteur proportionnelle
convert-img.sh --resize 50% ~/Images                 # photo.50%.jpg pour chaque image
convert-img.sh --max-mb 100 affiche.png              # affiche.max-100mb.png, si l'image dépasse 100 Mo
```

- `1200x627` : l'image tient dans ce cadre, **sans être déformée ni coupée**. Si ses proportions sont différentes, un des deux côtés est plus petit ; la taille réelle est affichée.
- `--max-mb` : réduit d'abord la qualité (JPEG et WebP, jusqu'à 60), puis la taille. 1 Mo = 1 000 000 octets.
- Dans un dossier, une image déjà redimensionnée (d'après son nom) n'est pas reprise.

## Date dans le nom

```bash
convert-img.sh --rename --dry-run ~/Photos           # montre les nouveaux noms, ne change rien
convert-img.sh --rename ~/Photos                     # IMG_2111.JPG devient 20260602_192728.img_2111.jpg
convert-img.sh --date-name ~/Photos                  # garde IMG_2111.JPG et crée 20260602_192728.img_2111.jpg
```

- La date est celle de la prise de vue (EXIF). Sans date EXIF, c'est celle du fichier, et le programme le dit.
- Un nom qui commence déjà par une date n'est pas changé.
- `--rename` ne remplace jamais un fichier, même avec `--force`.

## Logiciels nécessaires

ImageMagick (`imagemagick`) et le décodeur HEVC de libheif (`libheif-plugin-libde265` sur Ubuntu 24.04 et Debian 13, inclus dans libheif sur les versions plus anciennes). Le programme les vérifie au démarrage : en root dans un terminal, il propose de les installer ; sinon, il affiche la commande.

## Configuration

`/etc/default/convert-img.conf` (créé au premier lancement en root), puis `~/.convert-img.conf` : le dernier l'emporte, et la ligne de commande est prioritaire. Clés principales : `FORMAT`, `FROM`, `QUALITY`, `OUTPUT_FOLDER`.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
Usage : convert-img.sh [OPTION]... [CHEMIN]...
Convertit des images .heic, .jpg, .png et .webp en JPEG, en PNG ou en WebP, les redimensionne ou les renomme selon leur date.
Les originaux ne sont jamais modifiés (--rename change seulement leur nom).
CHEMIN : dossier (avec ses sous-dossiers) ou image ; défaut : le dossier courant. Aussi : IMAGE NOUVELLE_IMAGE.

Options (par ordre alphabétique) :
  --changelog              affiche le journal des modifications de ce programme
  --color WHEN             couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR)
  -c, --config FILE        ce fichier de configuration SEUL (défaut : /etc/default/convert-img.conf, puis ~/.convert-img.conf)
  --config-merge           réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs, puis quitte
  --date-name              nouvelles images nommées d'après la date de la photo, en minuscules : IMG_2111.JPG -> 20260602_192728.img_2111.jpg (clé DATE_NAME)
  --dry-run                montre ce qui serait converti, n'écrit rien
  --force                  remplace les images déjà présentes (clé FORCE)
  --format FORMAT          jpg, png, webp ou auto = .heic en jpg, les autres gardent leur format (actuel : auto ; clé FORMAT)
  --from TYPES             types lus dans un dossier : heic, jpg, png, webp, séparés par des virgules, ou all ; auto = heic, ou tous avec --date-name, --max-mb, --rename et --resize (actuel : auto ; clé FROM)
  -h, --help               affiche cette aide et quitte
  --jobs N                 photos converties en même temps, 0 = une par processeur (actuel : 0 ; clé JOBS)
  --lang LANG              langue des messages : fr ou en (clé LANGUAGE)
  --max-mb N               poids maximal de chaque image en Mo, ex. 100 ou 0.5 : la qualité, puis la taille sont réduites ; 0 = sans limite (actuel : 0 ; clé MAX_MB)
  --menu                   menu interactif des opérations courantes (terminal requis)
  --output-dir FOLDER      écrit les images dans ce dossier, avec les mêmes sous-dossiers (clé OUTPUT_FOLDER ; défaut : à côté des originaux)
  --quality N              qualité du JPEG et du WebP, de 1 à 100 (actuelle : 95 ; clé QUALITY)
  --rename                 renomme les ORIGINAUX qui ne commencent pas par une date, sans les convertir : IMG_2111.JPG devient 20260602_192728.img_2111.jpg
  --report-err             rapport d'erreurs à copier-coller à la fin
  --resize SIZE            1200x627 (tient dans ce cadre, sans déformer), 1200x (largeur), x627 (hauteur) ou 50% ; ajouté au nom : photo.1200x.png
  --theme N                thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (clé THEME)
  -v, --verbose            affiche chaque commande de conversion lancée (clé VERBOSE)
  --version                affiche la version et quitte

Configuration : /etc/default/convert-img.conf (créé au premier lancement en root), puis ~/.convert-img.conf ; la ligne de commande est prioritaire.
Codes de sortie : 0 tout est converti ou déjà présent ; 1 au moins une erreur ; 2 erreur d'usage ou logiciel manquant.
```
<!-- AIDE:FIN -->
