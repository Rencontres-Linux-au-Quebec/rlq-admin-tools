# convert-img.sh - conversion, taille et nom des images

Convertit des images `.heic` (iPhone, iPad), `.jpg`, `.png`, `.webp`, `.avif`, `.jxl`, `.tiff`, `.gif`, `.bmp` et RAW (`.cr3`, `.rw2`...) en JPEG, PNG, WebP, HEIC, AVIF, JPEG XL ou TIFF, une par une ou par dossier (sous-dossiers compris). Peut aussi les redimensionner et les renommer selon leur date. **Les originaux ne sont jamais modifiés** ; `--rename` change seulement leur nom.

- **Conservé** : date de prise de vue, appareil, position GPS, profil de couleur, orientation, date du fichier.
- **Perdu** : l'effet HDR et la carte de profondeur d'Apple ; la transparence dans un JPEG (fond blanc).
- **Relance sans risque** : une image déjà présente est ignorée, sauf avec `--force`.

> **Droits** : aucun droit particulier. En root, les images gardent le propriétaire de la photo.

## Sommaire

- [Convertir](#convertir)
- [Photos RAW et sortie HEIC](#photos-raw-et-sortie-heic)
- [AVIF, TIFF, GIF et BMP](#avif-tiff-gif-et-bmp)
- [JPEG XL](#jpeg-xl)
- [Redimensionner](#redimensionner)
- [Options d'ImageMagick](#options-dimagemagick)
- [ImageMagick ou GraphicsMagick](#imagemagick-ou-graphicsmagick)
- [Enlever le fond](#enlever-le-fond)
- [Quatre images en une](#quatre-images-en-une)
- [Date dans le nom](#date-dans-le-nom)
- [Logiciels nécessaires](#logiciels-nécessaires)
- [Configuration](#configuration)
- [Toutes les options](#toutes-les-options)

## Convertir

```bash
convert-img.sh ~/Photos                              # tous les .heic et RAW en JPEG, qualité 95
convert-img.sh --from png --format webp ~/Images     # tous les .png en WebP
convert-img.sh logo.png logo.webp                    # une image, avec le nom voulu
convert-img.sh --output-dir ~/Converties ~/Photos    # dans un autre dossier, avec les mêmes sous-dossiers
```

Dans un dossier, seuls les `.heic` et les RAW sont lus par défaut ; `--from` choisit d'autres types (`--from png,jpg`, `--from all`). Une image nommée directement est toujours lue.

## Photos RAW et sortie HEIC

```bash
convert-img.sh --from cr3,rw2 --format webp ~/Photos       # Canon .cr3 et Lumix .rw2 en WebP, sous-dossiers compris
convert-img.sh --from raw --format heic ~/Photos           # tous les types RAW en HEIC
convert-img.sh IMG_0001.CR3 IMG_0001.webp                  # une seule photo
convert-img.sh --from raw --format webp --resize 2048x --quality 85 ~/Photos    # plus légères, pour le web
```

- **Types lus** : `.cr3`, `.cr2`, `.crw` (Canon), `.rw2` (Lumix), `.nef`, `.nrw` (Nikon), `.arw` (Sony), `.raf` (Fujifilm), `.orf` (Olympus), `.pef` (Pentax), `.srw` (Samsung), `.dng`.
- **Rendu** : balance des blancs de l'appareil et luminosité standard. Il diffère du JPEG de l'appareil (styles d'image, corrections d'objectif). Pour un développement soigné : darktable ou RawTherapee.
- **Conservé** : date, appareil, objectif, réglages, position GPS. La photo est remise dans le bon sens. Le fichier RAW n'est jamais modifié : le garder, c'est le négatif.
- **Appareil très récent** : il faut une version de LibRaw qui le connaît ; sinon, le programme le dit et passe à la photo suivante.
- **HEIC** : écrit par `heif-enc`, avec un encodeur HEVC (voir [Logiciels nécessaires](#logiciels-nécessaires)). La plupart des navigateurs ne l'affichent pas : pour le web, prendre WebP.
- **WebP** : 16 383 pixels de côté au maximum.
- Une photo RAW demande beaucoup de mémoire : en cas d'échec, `--jobs 1`.

## AVIF, TIFF, GIF et BMP

```bash
convert-img.sh --from jpg,png --format avif --quality 80 ~/Photos    # plus légères que le JPEG et le WebP, pour le web
convert-img.sh --from avif --format jpg ~/Photos                     # pour un programme qui ne lit pas l'AVIF
convert-img.sh --from tif,bmp --format png ~/Numerisations           # sans perte
convert-img.sh --from raw --format tiff ~/Photos                     # pour la retouche ou l'impression
```

| Format | Lu | Écrit | Pour |
|---|---|---|---|
| `.avif` | oui | oui | le web : fichiers légers, transparence, navigateurs récents |
| `.tiff`, `.tif` | oui (première page) | oui, sans perte | l'impression, la retouche, l'archivage |
| `.gif` | oui (première image d'une animation) | non | anciennes images, converties en PNG |
| `.bmp` | oui | non | anciennes images et captures, converties en PNG |

- **AVIF** : écrit par `avifenc`, sinon par `heif-enc`. La qualité 95 est élevée pour ce format : 75 à 85 suffit pour le web. L'encodage est plus lent que celui du JPEG.
- **AVIF en 10 ou 12 bits** : `convert-img.sh --from raw --format avif --avif-depth 10 ~/Photos`. Dégradés (ciel, ombres) plus fins. Utile si la source a plus de 8 bits : RAW, PNG ou TIFF de 16 bits ; un JPEG n'a que 8 bits, rien n'est ajouté. 10 bits est un bon choix pour les photos ; 12 bits pour l'archivage, moins de programmes le lisent.
- **Odoo 18** : son sélecteur d'images refuse l'AVIF (`.jpg`, `.png`, `.svg`, `.gif`, `.webp` seulement) ; prendre `--format webp`.
- **TIFF** : ImageMagick 6 n'y copie pas les données EXIF ; la date du fichier est conservée. Pour garder l'appareil et les réglages : PNG, WebP ou AVIF.

## JPEG XL

```bash
convert-img.sh --from jpg --format jxl ~/Photos            # archiver des JPEG sans perte, environ 20 % plus légers
convert-img.sh photo.jxl photo.jpg                         # retrouver le JPEG d'origine, identique à l'octet près
convert-img.sh --from raw --format jxl --quality 90 ~/Photos
```

- **JPEG vers JXL** : sans perte tant que la qualité demandée est de 95 ou plus et que l'image n'est pas modifiée (`--resize`, options d'ImageMagick...) ; le programme affiche « sans perte ». Avec `--quality 80`, l'image est encodée de nouveau, plus légère, et le JPEG d'origine ne peut plus être retrouvé.
- **Autres images** : `--quality 100` est sans perte.
- **Lecture** : par `djxl`, du même paquet que `cjxl`. Beaucoup de programmes et de navigateurs ne lisent pas encore ce format : pour le web, prendre AVIF ou WebP.

## Redimensionner

```bash
convert-img.sh --resize 1200x627 banniere.png        # banniere.1200x627.png : exactement cette taille
convert-img.sh --resize 1200x banniere.png           # banniere.1200x.png : largeur 1200, hauteur proportionnelle
convert-img.sh --resize 50% ~/Images                 # photo.50%.jpg pour chaque image
convert-img.sh --max-mb 100 affiche.png              # affiche.100mb.png, si l'image dépasse 100 Mo
```

- `1200x` (largeur) et `x627` (hauteur) gardent les proportions. `1200x627` donne **exactement** cette taille : l'image est déformée si ses proportions sont différentes.
- `--suffix 2160p` remplace la taille dans le nom : `photo.2160p.jpg`.
- `--max-mb` : crée une autre image, réduit d'abord la qualité (JPEG, WebP, HEIC, AVIF et JPEG XL, jusqu'à 60), puis la taille. 1 Mo = 1 000 000 octets.
- Dans un dossier, une image déjà redimensionnée (d'après son nom) n'est pas reprise.

## Options d'ImageMagick

Les options habituelles d'ImageMagick et de GraphicsMagick s'écrivent avec **un seul tiret** et gardent leur sens. Une commande `gm convert` se reprend telle quelle :

```bash
convert-img.sh photo.jpg -resize 3840x2160^ -gravity center -extent 3840x2160 -quality 91 photo.2160p.webp
convert-img.sh --format webp --suffix 2160p -resize 3840x2160^ -gravity center -extent 3840x2160 ~/Images    # tout un dossier, en parallèle
```

- `-resize 1200x627` garde les proportions (sens d'ImageMagick) ; `--resize 1200x627` donne exactement cette taille.
- `-resize 1200x627^ -gravity center -extent 1200x627` donne aussi exactement cette taille, **sans déformer** : ce qui dépasse est coupé.
- La liste des options acceptées est à la fin de l'aide. Celles qui lisent ou écrivent d'autres fichiers (`-write`, `-draw`...) sont refusées.

## ImageMagick ou GraphicsMagick

```bash
convert-img.sh --engine graphicsmagick,imagemagick ~/Photos    # GraphicsMagick d'abord, ImageMagick s'il échoue
convert-img.sh --engine graphicsmagick --jobs 1 ~/Photos       # GraphicsMagick seulement, une image à la fois
```

- `auto` (défaut) : ImageMagick, puis GraphicsMagick si le premier échoue. Le programme qui a servi est indiqué quand ce n'est pas le premier.
- **Très grandes images (200 Mpixels)** : `policy.xml` d'ImageMagick (`/etc/ImageMagick-6/` sur Debian et Ubuntu, `/etc/ImageMagick-7/` ailleurs) peut limiter la mémoire, le disque et la largeur (16 000 pixels), et ImageMagick refuse l'image. GraphicsMagick ne lit pas ce fichier.
- Une image de 200 Mpixels demande plus d'un Go de mémoire, et `--jobs` multiplie ce besoin. En cas d'échec : `--jobs 1`.
- `--combine` et ses effets fonctionnent avec les deux ; l'ombre peut varier légèrement d'un programme à l'autre. Pour de très grandes photos, donner la taille finale : `--resize 3840x2160`.
- Seul ImageMagick a `-auto-level`, `-brightness-contrast`, `-splice`, `-transpose` et `-transverse`.

## Enlever le fond

```bash
convert-img.sh --remove-background photo.jpg                                    # photo.nobg.png, fond transparent
convert-img.sh --remove-background --format webp ~/Photos                       # toutes les images d'un dossier
convert-img.sh --remove-background --format jpg -background '#204080' photo.jpg    # autre couleur de fond
convert-img.sh --remove-background --bg-method color logo.jpg                   # fond uni seulement, sans rembg
```

- **Fond uni** (logo, produit sur fond blanc) : le fond est effacé depuis les bords. La même couleur à l'intérieur du sujet est gardée.
- **Vraie photo** : `rembg` trouve le sujet. Il s'installe avec `pipx install "rembg[cpu,cli]"` (Python 3.11 ou plus récent) ; dans un terminal, le programme propose de le faire. Le modèle est téléchargé à la première utilisation.
- Le choix entre les deux est automatique (`--bg-method auto`).
- Tout se passe sur l'ordinateur : aucune photo n'est envoyée sur Internet.
- Le sujet est cherché dans une copie réduite, puis le contour est agrandi : l'image garde sa taille, même à 200 Mpixels.
- Personnes : essayer `--bg-model u2net_human_seg`. Contour difficile : `--bg-model birefnet-general`, plus lent.
- Chaque modèle a sa propre licence : la vérifier avant un usage commercial, surtout `bria-rmbg`.

## Quatre images en une

```bash
convert-img.sh --combine affiche.jpg --effect 3d --resize 1200x627 haut-gauche.png haut-droite.png bas-gauche.png bas-droite.png
```

- `--effect` : `3d` (cadre en relief et ombre), `frame` (cadre), `shadow` (ombre) ou `none` (défaut).
- Chaque image est montrée en entier, dans ses proportions, au milieu de sa case. Le fond est blanc ; `-background '#203040'` le change.
- Avec `--resize 1200x627`, l'image finale a exactement cette taille et rien n'est déformé. Sans `--resize`, chaque case a la taille de la première image.
- La date et la position GPS des photos ne sont pas copiées dans l'image finale.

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

Le programme reconnaît le gestionnaire de paquets du système : `apt-get`, `dnf`, `zypper` ou `pacman`, dérivés compris (Mint, Rocky, Manjaro...). Il vérifie les logiciels au démarrage : en root dans un terminal, il propose de les installer ; sinon, il affiche la commande.

| | Debian, Ubuntu | Fedora, RHEL | openSUSE | Arch |
|---|---|---|---|---|
| ImageMagick | `imagemagick` | `ImageMagick ImageMagick-heic` | `ImageMagick` | `imagemagick libheif libjpeg-turbo libraw libwebp` |
| GraphicsMagick (facultatif, très grandes images) | `graphicsmagick` | `GraphicsMagick` | `GraphicsMagick` | `graphicsmagick` |
| Décodeur HEVC (photos d'iPhone) | `libheif-plugin-libde265` | `libheif-freeworld` (RPM Fusion) | `libheif-ffmpeg` (+ FFmpeg, VideoLAN) | `libheif` |
| Écriture de l'AVIF | `libavif-bin` | `libavif-tools` | non vérifié | `libavif` |
| JPEG XL | `libjxl-tools` | `libjxl-utils` | `libjxl-tools` | `libjxl` |
| Écriture du HEIC | `libheif-examples libheif-plugin-x265` | `libheif-tools`, `libheif-freeworld` (RPM Fusion) | non fourni | `libheif` |
| RAW, si ImageMagick ne les lit pas | `libraw-bin` | `LibRaw-samples` | `libraw-tools` | `libraw` |
| pipx (`rembg`) | `pipx` | `pipx` | `python3-pipx` | `python-pipx` |

- **Fedora et openSUSE** ne fournissent pas le décodeur HEVC (brevets). Le programme n'ajoute jamais un dépôt : il indique lequel activer. Sans lui, les photos d'iPhone échouent ; les autres images sont converties.
- **RHEL, Rocky, AlmaLinux** : ces paquets viennent d'EPEL, à activer d'abord.
- **Arch** : si l'installation échoue, mettre d'abord le système à jour (`pacman -Syu`).
- **Systèmes en lecture seule** (Fedora Silverblue) : le programme nomme les logiciels manquants, sans les installer.
- `python3` lit la date des photos.

## Configuration

`/etc/default/convert-img.conf` (créé au premier lancement en root), puis `~/.convert-img.conf` : le dernier l'emporte, et la ligne de commande est prioritaire. Clés principales : `ENGINE`, `FORMAT`, `FROM`, `QUALITY`, `OUTPUT_FOLDER`.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
Usage : convert-img.sh [OPTION]... [CHEMIN]...
        convert-img.sh --combine NOUVELLE_IMAGE [OPTION]... HAUT_GAUCHE HAUT_DROITE BAS_GAUCHE BAS_DROITE
Convertit des images .heic, .jpg, .png, .webp, .avif, .jxl, .tiff, .gif, .bmp et RAW (.cr3, .rw2...) en JPEG, PNG, WebP, HEIC, AVIF, JPEG XL ou TIFF, les redimensionne ou les renomme selon leur date.
Les originaux ne sont jamais modifiés (--rename change seulement leur nom).
CHEMIN : dossier (avec ses sous-dossiers) ou image ; défaut : le dossier courant. Aussi : IMAGE NOUVELLE_IMAGE.

Options (par ordre alphabétique) :
  --avif-depth BITS        bits par couleur des fichiers AVIF : 8 (lu partout), 10 (dégradés plus fins, HDR) ou 12 (archivage) ; utile si la source a plus de 8 bits : RAW, PNG ou TIFF de 16 bits (actuel : 8 ; clé AVIF_DEPTH)
  --bg-method METHOD       avec --remove-background : ai (rembg, pour une vraie photo), color (fond de couleur unie) ou auto = color si le fond est uni, sinon ai (actuel : auto ; clé BG_METHOD)
  --bg-model MODEL         modèle de rembg : u2net, u2netp (léger), u2net_human_seg (personnes), isnet-general-use, birefnet-general (lent, plus précis)... (actuel : u2net ; clé BG_MODEL)
  --changelog              affiche le journal des modifications de ce programme
  --color WHEN             couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR)
  --combine NEW_IMAGE      réunit QUATRE images en une seule : haut-gauche, haut-droite, bas-gauche, bas-droite (voir --effect et --resize)
  -c, --config FILE        ce fichier de configuration SEUL (défaut : /etc/default/convert-img.conf, puis ~/.convert-img.conf)
  --config-merge           réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs, puis quitte
  --date-name              nouvelles images nommées d'après la date de la photo, en minuscules : IMG_2111.JPG -> 20260602_192728.img_2111.jpg (clé DATE_NAME)
  --dry-run                montre ce qui serait converti, n'écrit rien
  --effect EFFECT          avec --combine, autour de chaque image : 3d (cadre en relief et ombre), frame (cadre), shadow (ombre) ou none (défaut)
  --engine ORDER           programme de conversion : imagemagick, graphicsmagick, ou les deux dans l'ordre d'essai (graphicsmagick,imagemagick) ; auto = imagemagick, puis graphicsmagick s'il échoue (actuel : auto ; clé ENGINE)
  --force                  remplace les images déjà présentes (clé FORCE)
  --format FORMAT          jpg, png, webp, heic, avif, jxl, tiff ou auto = .heic et RAW en jpg, .gif et .bmp en png, les autres gardent leur format (actuel : auto ; clé FORMAT)
  --from TYPES             types lus dans un dossier : heic, jpg, png, webp, avif, jxl, tiff, gif, bmp, raw (ou un seul : cr3, rw2, cr2, nef, arw, dng...), séparés par des virgules, ou all ; auto = heic et raw, ou tous avec --date-name, --max-mb, --rename et --resize (actuel : auto ; clé FROM)
  -h, --help               affiche cette aide et quitte
  --jobs N                 photos converties en même temps, 0 = une par processeur (actuel : 0 ; clé JOBS)
  --lang LANG              langue des messages : fr ou en (clé LANGUAGE)
  --max-mb N               poids maximal de chaque image en Mo, ex. 100 ou 0.5 : une autre image est créée, photo.100mb.jpg, de qualité puis de taille réduites ; 0 = sans limite (actuel : 0 ; clé MAX_MB)
  --menu                   menu interactif des opérations courantes (terminal requis)
  --output-dir FOLDER      écrit les images dans ce dossier, avec les mêmes sous-dossiers (clé OUTPUT_FOLDER ; défaut : à côté des originaux)
  --quality N              qualité du JPEG, du WebP, du HEIC, de l'AVIF et du JPEG XL, de 1 à 100 (actuelle : 95 ; clé QUALITY)
  --remove-background      enlève le fond : photo.nobg.png, transparent ; en jpg, fond blanc ou celui de -background (voir --bg-method)
  --rename                 renomme les ORIGINAUX qui ne commencent pas par une date, sans les convertir : IMG_2111.JPG devient 20260602_192728.img_2111.jpg
  --report-err             rapport d'erreurs à copier-coller à la fin
  --resize SIZE            1200x (largeur) ou x627 (hauteur) gardent les proportions ; 1200x627 donne exactement cette taille, proportions changées ; 50% ; ajouté au nom : photo.1200x.png
  --suffix TEXT            texte mis avant l'extension, à la place de la taille : --suffix 2160p donne photo.2160p.webp
  --theme N                thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (clé THEME)
  -v, --verbose            affiche chaque commande de conversion lancée (clé VERBOSE)
  --version                affiche la version et quitte

Options d'ImageMagick et de GraphicsMagick, avec UN tiret et leur sens d'origine, dans l'ordre donné :
  -background -blur -border -bordercolor -brightness-contrast -colors -colorspace -crop -density -depth -extent
  -filter -frame -fuzz -gamma -gravity -interlace -level -mattecolor -modulate -quality -raise -resize -rotate
  -sharpen -shave -splice -thumbnail -transparent -type -unsharp -auto-level -auto-orient -despeckle -enhance
  -equalize -flip -flop -monochrome -negate -normalize -strip -transpose -transverse -trim
  Exemple : convert-img.sh photo.jpg -resize 3840x2160^ -gravity center -extent 3840x2160 -quality 91 photo.2160p.webp
  -resize 1200x627 garde les proportions (sens d'ImageMagick) ; --resize 1200x627 donne exactement cette taille.

Configuration : /etc/default/convert-img.conf (créé au premier lancement en root), puis ~/.convert-img.conf ; la ligne de commande est prioritaire.
Codes de sortie : 0 tout est converti ou déjà présent ; 1 au moins une erreur ; 2 erreur d'usage ou logiciel manquant.
```
<!-- AIDE:FIN -->
