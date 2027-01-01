# convert-img.sh - conversion, size and name of images

Converts `.heic` (iPhone, iPad), `.jpg`, `.png`, `.webp`, `.avif`, `.jxl`, `.tiff`, `.gif`, `.bmp` and RAW (`.cr3`, `.rw2`...) images to JPEG, PNG, WebP, HEIC, AVIF, JPEG XL or TIFF, one by one or by folder (with its sub-folders). It can also change their size and rename them after their date. **The originals are never changed**; `--rename` changes their name only.

- **Kept**: date the picture was taken, camera, GPS position, color profile, orientation, date of the file.
- **Lost**: the HDR effect and the depth map of Apple; the transparency in a JPEG (white background).
- **Safe to run again**: an image that already exists is skipped, unless `--force` is given.

> **Rights**: no special right. As root, the images keep the owner of the picture.

## Contents

- [Convert](#convert)
- [RAW pictures and HEIC output](#raw-pictures-and-heic-output)
- [AVIF, TIFF, GIF and BMP](#avif-tiff-gif-and-bmp)
- [JPEG XL](#jpeg-xl)
- [Change the size](#change-the-size)
- [Options of ImageMagick](#options-of-imagemagick)
- [ImageMagick or GraphicsMagick](#imagemagick-or-graphicsmagick)
- [Remove the background](#remove-the-background)
- [Four images in one](#four-images-in-one)
- [Date in the name](#date-in-the-name)
- [Software needed](#software-needed)
- [Configuration](#configuration)
- [All options](#all-options)

## Convert

```bash
convert-img.sh ~/Pictures                              # every .heic and RAW to JPEG, quality 95
convert-img.sh --from png --format webp ~/Images       # every .png to WebP
convert-img.sh logo.png logo.webp                      # one image, with the name wanted
convert-img.sh --output-dir ~/Converted ~/Pictures     # in another folder, with the same sub-folders
```

In a folder, only the `.heic` and RAW files are read by default; `--from` chooses other types (`--from png,jpg`, `--from all`). An image named directly is always read.

## RAW pictures and HEIC output

```bash
convert-img.sh --from cr3,rw2 --format webp ~/Pictures     # Canon .cr3 and Lumix .rw2 to WebP, with the sub-folders
convert-img.sh --from raw --format heic ~/Pictures         # every RAW type to HEIC
convert-img.sh IMG_0001.CR3 IMG_0001.webp                  # a single picture
convert-img.sh --from raw --format webp --resize 2048x --quality 85 ~/Pictures    # lighter, for the web
```

- **Types read**: `.cr3`, `.cr2`, `.crw` (Canon), `.rw2` (Lumix), `.nef`, `.nrw` (Nikon), `.arw` (Sony), `.raf` (Fujifilm), `.orf` (Olympus), `.pef` (Pentax), `.srw` (Samsung), `.dng`.
- **Result**: white balance of the camera and standard brightness. It is not the same as the JPEG of the camera (picture styles, lens corrections). For a careful development: darktable or RawTherapee.
- **Kept**: date, camera, lens, settings, GPS position. The picture is turned the right way up. The RAW file is never changed: keep it, it is the negative.
- **Very recent camera**: the version of LibRaw must know it; otherwise the program says so and goes on with the next picture.
- **HEIC**: written by `heif-enc`, with an HEVC encoder (see [Software needed](#software-needed)). Most browsers do not show it: for the web, take WebP.
- **WebP**: at most 16,383 pixels on a side.
- A RAW picture needs a lot of memory: when it fails, `--jobs 1`.

## AVIF, TIFF, GIF and BMP

```bash
convert-img.sh --from jpg,png --format avif --quality 80 ~/Pictures    # lighter than JPEG and WebP, for the web
convert-img.sh --from avif --format jpg ~/Pictures                     # for a program that does not read AVIF
convert-img.sh --from tif,bmp --format png ~/Scans                     # no loss
convert-img.sh --from raw --format tiff ~/Pictures                     # for retouching or printing
```

| Format | Read | Written | For |
|---|---|---|---|
| `.avif` | yes | yes | the web: light files, transparency, recent browsers |
| `.tiff`, `.tif` | yes (first page) | yes, no loss | printing, retouching, archives |
| `.gif` | yes (first image of an animation) | no | old images, converted to PNG |
| `.bmp` | yes | no | old images and screenshots, converted to PNG |

- **AVIF**: written by `avifenc`, otherwise by `heif-enc`. Quality 95 is high for this format: 75 to 85 is enough for the web. It is slower to write than JPEG.
- **AVIF in 10 or 12 bits**: `convert-img.sh --from raw --format avif --avif-depth 10 ~/Pictures`. Finer gradients (sky, shadows). Useful when the source has more than 8 bits: RAW, 16-bit PNG or TIFF; a JPEG has 8 bits only, nothing is added. 10 bits is a good choice for photos; 12 bits for archives, fewer programs read it.
- **Odoo 18**: its image picker refuses AVIF (`.jpg`, `.png`, `.svg`, `.gif`, `.webp` only); take `--format webp`.
- **TIFF**: ImageMagick 6 does not copy the EXIF data into it; the date of the file is kept. To keep the camera and the settings: PNG, WebP or AVIF.

## JPEG XL

```bash
convert-img.sh --from jpg --format jxl ~/Pictures          # keep JPEG files without loss, about 20 % lighter
convert-img.sh photo.jxl photo.jpg                         # get the first JPEG back, the same to the byte
convert-img.sh --from raw --format jxl --quality 90 ~/Pictures
```

- **JPEG to JXL**: no loss as long as the quality asked is 95 or more and the picture is not changed (`--resize`, options of ImageMagick...); the program shows "no loss". With `--quality 80`, the picture is encoded again, lighter, and the first JPEG cannot be given back.
- **Other images**: `--quality 100` has no loss.
- **Reading**: by `djxl`, of the same package as `cjxl`. Many programs and browsers do not read this format yet: for the web, take AVIF or WebP.

## Change the size

```bash
convert-img.sh --resize 1200x627 banner.png            # banner.1200x627.png: exactly this size
convert-img.sh --resize 1200x banner.png               # banner.1200x.png: width 1200, height in proportion
convert-img.sh --resize 50% ~/Images                   # photo.50%.jpg for each image
convert-img.sh --max-mb 100 poster.png                 # poster.100mb.png, if the image is over 100 MB
```

- `1200x` (width) and `x627` (height) keep the proportions. `1200x627` gives **exactly** this size: the image is distorted when its proportions are different.
- `--suffix 2160p` replaces the size in the name: `photo.2160p.jpg`.
- `--max-mb`: makes another image, reduces the quality first (JPEG, WebP, HEIC, AVIF and JPEG XL, down to 60), then the size. 1 MB = 1,000,000 bytes.
- In a folder, an image already resized (from its name) is not taken again.

## Options of ImageMagick

The usual options of ImageMagick and GraphicsMagick are written with **a single dash** and keep their meaning. A `gm convert` command can be used as it is:

```bash
convert-img.sh photo.jpg -resize 3840x2160^ -gravity center -extent 3840x2160 -quality 91 photo.2160p.webp
convert-img.sh --format webp --suffix 2160p -resize 3840x2160^ -gravity center -extent 3840x2160 ~/Images    # a whole folder, in parallel
```

- `-resize 1200x627` keeps the proportions (meaning of ImageMagick); `--resize 1200x627` gives exactly this size.
- `-resize 1200x627^ -gravity center -extent 1200x627` also gives exactly this size, **not distorted**: what is outside is cropped.
- The options accepted are listed at the end of the help. The ones that read or write other files (`-write`, `-draw`...) are refused.

## ImageMagick or GraphicsMagick

```bash
convert-img.sh --engine graphicsmagick,imagemagick ~/Pictures    # GraphicsMagick first, ImageMagick when it fails
convert-img.sh --engine graphicsmagick --jobs 1 ~/Pictures       # GraphicsMagick only, one image at a time
```

- `auto` (default): ImageMagick, then GraphicsMagick when the first one fails. The program used is shown when it is not the first one.
- **Very large images (200 megapixels)**: `policy.xml` of ImageMagick (`/etc/ImageMagick-6/` on Debian and Ubuntu, `/etc/ImageMagick-7/` elsewhere) can limit the memory, the disk and the width (16,000 pixels), and ImageMagick refuses the image. GraphicsMagick does not read this file.
- A 200 megapixel image needs more than 1 GB of memory, and `--jobs` multiplies it. When it fails: `--jobs 1`.
- `--combine` and its effects work with both; the shadow can be slightly different from one program to the other. For very large pictures, give the final size: `--resize 3840x2160`.
- Only ImageMagick has `-auto-level`, `-brightness-contrast`, `-splice`, `-transpose` and `-transverse`.

## Remove the background

```bash
convert-img.sh --remove-background photo.jpg                                    # photo.nobg.png, transparent background
convert-img.sh --remove-background --format webp ~/Pictures                     # every image of a folder
convert-img.sh --remove-background --format jpg -background '#204080' photo.jpg    # another background color
convert-img.sh --remove-background --bg-method color logo.jpg                   # plain background only, without rembg
```

- **Plain background** (logo, product on white): the background is erased from the sides. The same color inside the subject is kept.
- **Real photo**: `rembg` finds the subject. It is installed with `pipx install "rembg[cpu,cli]"` (Python 3.11 or later); in a terminal, the program offers to do it. The model is downloaded at the first use.
- The choice between the two is automatic (`--bg-method auto`).
- Everything is done on the computer: no picture is sent on the Internet.
- The subject is looked for in a small copy, then the outline is enlarged: the image keeps its size, even with 200 megapixels.
- People: try `--bg-model u2net_human_seg`. Difficult outline: `--bg-model birefnet-general`, slower.
- Each model has its own license: check it before a commercial use, above all `bria-rmbg`.

## Four images in one

```bash
convert-img.sh --combine poster.jpg --effect 3d --resize 1200x627 top-left.png top-right.png bottom-left.png bottom-right.png
```

- `--effect`: `3d` (raised frame and shadow), `frame`, `shadow` or `none` (default).
- Each image is shown whole, in its proportions, in the middle of its tile. The background is white; `-background '#203040'` changes it.
- With `--resize 1200x627`, the final image has exactly this size and nothing is distorted. Without `--resize`, each tile has the size of the first image.
- The date and the GPS position of the pictures are not copied in the final image.

## Date in the name

```bash
convert-img.sh --rename --dry-run ~/Pictures           # shows the new names, changes nothing
convert-img.sh --rename ~/Pictures                     # IMG_2111.JPG becomes 20260602_192728.img_2111.jpg
convert-img.sh --date-name ~/Pictures                  # keeps IMG_2111.JPG and makes 20260602_192728.img_2111.jpg
```

- The date is the one of the shot (EXIF). Without an EXIF date, it is the one of the file, and the program says so.
- A name that already starts with a date is not changed.
- `--rename` never replaces a file, even with `--force`.

## Software needed

The program recognizes the package manager of the system: `apt-get`, `dnf`, `zypper` or `pacman`, derived distributions included (Mint, Rocky, Manjaro...). It checks the software at startup: as root in a terminal, it offers to install it; otherwise, it shows the command.

| | Debian, Ubuntu | Fedora, RHEL | openSUSE | Arch |
|---|---|---|---|---|
| ImageMagick | `imagemagick` | `ImageMagick ImageMagick-heic` | `ImageMagick` | `imagemagick libheif libjpeg-turbo libraw libwebp` |
| GraphicsMagick (optional, very large images) | `graphicsmagick` | `GraphicsMagick` | `GraphicsMagick` | `graphicsmagick` |
| HEVC decoder (iPhone pictures) | `libheif-plugin-libde265` | `libheif-freeworld` (RPM Fusion) | `libheif-ffmpeg` (+ FFmpeg, VideoLAN) | `libheif` |
| Writing of AVIF | `libavif-bin` | `libavif-tools` | not checked | `libavif` |
| JPEG XL | `libjxl-tools` | `libjxl-utils` | `libjxl-tools` | `libjxl` |
| Writing of HEIC | `libheif-examples libheif-plugin-x265` | `libheif-tools`, `libheif-freeworld` (RPM Fusion) | not provided | `libheif` |
| RAW, when ImageMagick does not read them | `libraw-bin` | `LibRaw-samples` | `libraw-tools` | `libraw` |
| pipx (`rembg`) | `pipx` | `pipx` | `python3-pipx` | `python-pipx` |

- **Fedora and openSUSE** do not provide the HEVC decoder (patents). The program never adds a repository: it tells which one to enable. Without it, the iPhone pictures fail; the other images are converted.
- **RHEL, Rocky, AlmaLinux**: these packages come from EPEL, to enable first.
- **Arch**: when the installation fails, update the system first (`pacman -Syu`).
- **Read-only systems** (Fedora Silverblue): the program names the missing software, without installing it.
- `python3` reads the date of the pictures.

## Configuration

`/etc/default/convert-img.conf` (created by the first run as root), then `~/.convert-img.conf`: the last one wins, and the command line has priority. Main keys: `ENGINE`, `FORMAT`, `FROM`, `QUALITY`, `OUTPUT_FOLDER`.

## All options

<!-- AIDE:DEBUT -->
```text
Usage: convert-img.sh [OPTION]... [PATH]...
       convert-img.sh --combine NEW_IMAGE [OPTION]... TOP_LEFT TOP_RIGHT BOTTOM_LEFT BOTTOM_RIGHT
Converts .heic, .jpg, .png, .webp, .avif, .jxl, .tiff, .gif, .bmp and RAW (.cr3, .rw2...) images to JPEG, PNG, WebP, HEIC, AVIF, JPEG XL or TIFF, changes their size or renames them after their date.
The originals are never changed (--rename changes their name only).
PATH: folder (with its sub-folders) or image; default: the current folder. Also: IMAGE NEW_IMAGE.

Options (sorted alphabetically):
  --avif-depth BITS        bits for each color in the AVIF files: 8 (read everywhere), 10 (finer gradients, HDR) or 12 (archives); useful when the source has more than 8 bits: RAW, 16-bit PNG or TIFF (current: 8; key AVIF_DEPTH)
  --bg-method METHOD       with --remove-background: ai (rembg, for a real photo), color (plain background) or auto = color when the background is plain, otherwise ai (current: auto; key BG_METHOD)
  --bg-model MODEL         model of rembg: u2net, u2netp (light), u2net_human_seg (people), isnet-general-use, birefnet-general (slow, more precise)... (current: u2net; key BG_MODEL)
  --changelog              show the change log of this program
  --color WHEN             colors: auto = on a terminal only (default); always = also in a pipe or a file (--color always | less -R); never = none (key COLOR)
  --combine NEW_IMAGE      puts FOUR images in a single one: top left, top right, bottom left, bottom right (see --effect and --resize)
  -c, --config FILE        this configuration file ONLY (default: /etc/default/convert-img.conf, then ~/.convert-img.conf)
  --config-merge           rewrite the configuration file from the NEW default configuration, keeping its values, then exit
  --date-name              new images named after the date of the picture, in lower case: IMG_2111.JPG -> 20260602_192728.img_2111.jpg (key DATE_NAME)
  --dry-run                show what would be converted, write nothing
  --effect EFFECT          with --combine, around each image: 3d (raised frame and shadow), frame, shadow or none (default)
  --engine ORDER           conversion program: imagemagick, graphicsmagick, or both in the order to try (graphicsmagick,imagemagick); auto = imagemagick, then graphicsmagick when it fails (current: auto; key ENGINE)
  --force                  replace the images that already exist (key FORCE)
  --format FORMAT          jpg, png, webp, heic, avif, jxl, tiff or auto = .heic and RAW to jpg, .gif and .bmp to png, the others keep their format (current: auto; key FORMAT)
  --from TYPES             types read in a folder: heic, jpg, png, webp, avif, jxl, tiff, gif, bmp, raw (or a single one: cr3, rw2, cr2, nef, arw, dng...), separated by commas, or all; auto = heic and raw, or every type with --date-name, --max-mb, --rename and --resize (current: auto; key FROM)
  -h, --help               show this help and exit
  --jobs N                 pictures converted at the same time, 0 = one per processor (current: 0; key JOBS)
  --lang LANG              language of the messages: fr or en (key LANGUAGE)
  --max-mb N               largest weight of each image in MB, e.g. 100 or 0.5: another image is made, photo.100mb.jpg, with a lower quality, then a smaller size; 0 = no limit (current: 0; key MAX_MB)
  --menu                   interactive menu of the common operations (terminal required)
  --output-dir FOLDER      write the images in this folder, with the same sub-folders (key OUTPUT_FOLDER; default: next to the originals)
  --quality N              JPEG, WebP, HEIC, AVIF and JPEG XL quality, 1 to 100 (current: 95; key QUALITY)
  --remove-background      removes the background: photo.nobg.png, transparent; in jpg, white background or the one of -background (see --bg-method)
  --rename                 renames the ORIGINALS that do not start with a date, without any conversion: IMG_2111.JPG becomes 20260602_192728.img_2111.jpg
  --report-err             error report to copy and paste at the end
  --resize SIZE            1200x (width) or x627 (height) keep the proportions; 1200x627 gives exactly this size, proportions changed; 50%; added to the name: photo.1200x.png
  --suffix TEXT            text put before the extension, instead of the size: --suffix 2160p gives photo.2160p.webp
  --theme N                color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (key THEME)
  -v, --verbose            show each conversion command run (key VERBOSE)
  --version                show the version and exit

Options of ImageMagick and GraphicsMagick, with ONE dash and their original meaning, in the order given:
  -background -blur -border -bordercolor -brightness-contrast -colors -colorspace -crop -density -depth -extent
  -filter -frame -fuzz -gamma -gravity -interlace -level -mattecolor -modulate -quality -raise -resize -rotate
  -sharpen -shave -splice -thumbnail -transparent -type -unsharp -auto-level -auto-orient -despeckle -enhance
  -equalize -flip -flop -monochrome -negate -normalize -strip -transpose -transverse -trim
  Example: convert-img.sh photo.jpg -resize 3840x2160^ -gravity center -extent 3840x2160 -quality 91 photo.2160p.webp
  -resize 1200x627 keeps the proportions (meaning of ImageMagick); --resize 1200x627 gives exactly this size.

Configuration: /etc/default/convert-img.conf (created by the first run as root), then ~/.convert-img.conf; the command line has priority.
Exit codes: 0 everything is converted or already there; 1 at least one error; 2 usage error or missing software.
```
<!-- AIDE:FIN -->
