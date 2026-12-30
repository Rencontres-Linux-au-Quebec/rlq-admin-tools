# convert-img.sh - conversion, size and name of images

Converts `.heic` (iPhone, iPad), `.jpg`, `.png` and `.webp` images to JPEG, PNG or WebP, one by one or by folder (with its sub-folders). It can also change their size and rename them after their date. **The originals are never changed**; `--rename` changes their name only.

- **Kept**: date the picture was taken, camera, GPS position, color profile, orientation, date of the file.
- **Lost**: the HDR effect and the depth map of Apple; the transparency in a JPEG (white background).
- **Safe to run again**: an image that already exists is skipped, unless `--force` is given.

> **Rights**: no special right. As root, the images keep the owner of the picture.

## Contents

- [Convert](#convert)
- [Change the size](#change-the-size)
- [Date in the name](#date-in-the-name)
- [Software needed](#software-needed)
- [Configuration](#configuration)
- [All options](#all-options)

## Convert

```bash
convert-img.sh ~/Pictures                              # every .heic to JPEG, quality 95
convert-img.sh --from png --format webp ~/Images       # every .png to WebP
convert-img.sh logo.png logo.webp                      # one image, with the name wanted
convert-img.sh --output-dir ~/Converted ~/Pictures     # in another folder, with the same sub-folders
```

In a folder, only the `.heic` files are read by default; `--from` chooses other types (`--from png,jpg`, `--from all`). An image named directly is always read.

## Change the size

```bash
convert-img.sh --resize 1200x627 banner.png            # banner.1200x627.png
convert-img.sh --resize 1200x banner.png               # banner.1200x.png: width 1200, height in proportion
convert-img.sh --resize 50% ~/Images                   # photo.50%.jpg for each image
convert-img.sh --max-mb 100 poster.png                 # poster.max-100mb.png, if the image is over 100 MB
```

- `1200x627`: the image fits in this frame, **not distorted and not cropped**. When its proportions are different, one of the sides is smaller; the real size is shown.
- `--max-mb`: reduces the quality first (JPEG and WebP, down to 60), then the size. 1 MB = 1,000,000 bytes.
- In a folder, an image already resized (from its name) is not taken again.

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

ImageMagick (`imagemagick`) and the HEVC decoder of libheif (`libheif-plugin-libde265` on Ubuntu 24.04 and Debian 13, included in libheif on older versions). The program checks them at startup: as root in a terminal, it offers to install them; otherwise, it shows the command.

## Configuration

`/etc/default/convert-img.conf` (created by the first run as root), then `~/.convert-img.conf`: the last one wins, and the command line has priority. Main keys: `FORMAT`, `FROM`, `QUALITY`, `OUTPUT_FOLDER`.

## All options

<!-- AIDE:DEBUT -->
```text
Usage: convert-img.sh [OPTION]... [PATH]...
Converts .heic, .jpg, .png and .webp images to JPEG, PNG or WebP, changes their size or renames them after their date.
The originals are never changed (--rename changes their name only).
PATH: folder (with its sub-folders) or image; default: the current folder. Also: IMAGE NEW_IMAGE.

Options (sorted alphabetically):
  --changelog              show the change log of this program
  --color WHEN             colors: auto = on a terminal only (default); always = also in a pipe or a file (--color always | less -R); never = none (key COLOR)
  -c, --config FILE        this configuration file ONLY (default: /etc/default/convert-img.conf, then ~/.convert-img.conf)
  --config-merge           rewrite the configuration file from the NEW default configuration, keeping its values, then exit
  --date-name              new images named after the date of the picture, in lower case: IMG_2111.JPG -> 20260602_192728.img_2111.jpg (key DATE_NAME)
  --dry-run                show what would be converted, write nothing
  --force                  replace the images that already exist (key FORCE)
  --format FORMAT          jpg, png, webp or auto = .heic to jpg, the others keep their format (current: auto; key FORMAT)
  --from TYPES             types read in a folder: heic, jpg, png, webp, separated by commas, or all; auto = heic, or every type with --date-name, --max-mb, --rename and --resize (current: auto; key FROM)
  -h, --help               show this help and exit
  --jobs N                 pictures converted at the same time, 0 = one per processor (current: 0; key JOBS)
  --lang LANG              language of the messages: fr or en (key LANGUAGE)
  --max-mb N               largest weight of each image in MB, e.g. 100 or 0.5: the quality, then the size are reduced; 0 = no limit (current: 0; key MAX_MB)
  --menu                   interactive menu of the common operations (terminal required)
  --output-dir FOLDER      write the images in this folder, with the same sub-folders (key OUTPUT_FOLDER; default: next to the originals)
  --quality N              JPEG and WebP quality, 1 to 100 (current: 95; key QUALITY)
  --rename                 renames the ORIGINALS that do not start with a date, without any conversion: IMG_2111.JPG becomes 20260602_192728.img_2111.jpg
  --report-err             error report to copy and paste at the end
  --resize SIZE            1200x627 (fits in this frame, not distorted), 1200x (width), x627 (height) or 50%; added to the name: photo.1200x.png
  --theme N                color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (key THEME)
  -v, --verbose            show each conversion command run (key VERBOSE)
  --version                show the version and exit

Configuration: /etc/default/convert-img.conf (created by the first run as root), then ~/.convert-img.conf; the command line has priority.
Exit codes: 0 everything is converted or already there; 1 at least one error; 2 usage error or missing software.
```
<!-- AIDE:FIN -->
