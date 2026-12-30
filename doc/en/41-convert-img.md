# convert-img.sh - image conversion (.heic to JPEG or PNG)

Converts every `.heic` picture (iPhone, iPad) of a folder and of its sub-folders. **The originals are never changed nor deleted.**

- **Kept**: date the picture was taken, camera, GPS position, color profile, orientation, date of the file.
- **Lost**: what JPEG and PNG cannot hold, such as the HDR effect and the depth map of Apple.
- **Safe to run again**: an image that already exists is skipped, unless `--force` is given.

> **Rights**: no special right. As root, the images keep the owner of the picture.

## Contents

- [Getting started](#getting-started)
- [Quality](#quality)
- [Software needed](#software-needed)
- [Configuration](#configuration)
- [All options](#all-options)

## Getting started

```bash
convert-img.sh --dry-run ~/Pictures                    # shows the pictures to convert, writes nothing
convert-img.sh ~/Pictures                              # JPEG, quality 95, next to the originals
convert-img.sh --format png ~/Pictures                 # PNG
convert-img.sh --output-dir ~/Converted ~/Pictures     # in another folder, with the same sub-folders
```

## Quality

- **JPEG**: quality 95 by default (`--quality`, key `QUALITY`), colors without reduction (4:4:4).
- **PNG**: no loss after the decoding, but much bigger files.

## Software needed

ImageMagick (`imagemagick`) and the HEVC decoder of libheif (`libheif-plugin-libde265` on Ubuntu 24.04 and Debian 13, included in libheif on older versions). The program checks them at startup: as root in a terminal, it offers to install them; otherwise, it shows the command.

## Configuration

`/etc/default/convert-img.conf` (created by the first run as root), then `~/.convert-img.conf`: the last one wins, and the command line has priority. Main keys: `FORMAT`, `QUALITY`, `OUTPUT_FOLDER`.

## All options

<!-- AIDE:DEBUT -->
```text
Usage: convert-img.sh [OPTION]... [PATH]...
Converts the .heic pictures of a folder and of its sub-folders to JPEG or PNG. The originals are never changed.
PATH: folder or .heic file (default: the current folder).

Options (sorted alphabetically):
  --changelog              show the change log of this program
  -c, --config FILE        this configuration file ONLY (default: /etc/default/convert-img.conf, then ~/.convert-img.conf)
  --config-merge           rewrite the configuration file from the NEW default configuration, keeping its values, then exit
  --dry-run                show what would be converted, write nothing
  --force                  replace the images that already exist (key FORCE)
  --format FORMAT          jpg or png (current: jpg; key FORMAT)
  -h, --help               show this help and exit
  --jobs N                 pictures converted at the same time, 0 = one per processor (current: 0; key JOBS)
  --lang LANG              language of the messages: fr or en (key LANGUAGE)
  --menu                   interactive menu of the common operations (terminal required)
  --output-dir FOLDER      write the images in this folder, with the same sub-folders (key OUTPUT_FOLDER; default: next to the originals)
  --quality N              JPEG quality, 1 to 100 (current: 95; key QUALITY)
  --report-err             error report to copy and paste at the end
  --theme N                color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (key THEME)
  -v, --verbose            show each conversion command run (key VERBOSE)
  --version                show the version and exit

Configuration: /etc/default/convert-img.conf (created by the first run as root), then ~/.convert-img.conf; the command line has priority.
Exit codes: 0 everything is converted or already there; 1 at least one error; 2 usage error or missing software.
```
<!-- AIDE:FIN -->
