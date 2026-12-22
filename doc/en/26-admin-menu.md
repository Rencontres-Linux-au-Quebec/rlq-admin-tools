# admin-menu.sh - single menu for the administration programs

A single entry point for the programs of the repository that have a `--menu` option. The menu reads the list of those programs, starts them with their own parameters, then returns to the menu. It helps a volunteer who does not remember the program names.

- **Graphical menu** with `dialog` when it is installed; **text menu** otherwise, with the same content.
- **No change of its own**: the menu only starts the programs. Each program keeps its own rights and confirmations.
- **Language**: French or English, from the configuration or the locale.

> **Rights**: the menu is shown to any user. The programs it starts ask for their own rights (often root); the menu does not bypass them.

## Contents

- [Getting started (without root)](#getting-started-without-root)
- [What the menu does](#what-the-menu-does)
- [Configuration](#configuration)
- [All options](#all-options)

## Getting started (without root)

```bash
admin-menu.sh --list                 # programs of the repository that have --menu, with their version
admin-menu.sh --install-dialog       # installs dialog (apt, root) for a graphical menu
admin-menu.sh --report-err           # error report to copy and paste when something goes wrong
admin-menu.sh                        # opens the menu
```

## What the menu does

1. It reads the list of programs that declare `--menu` (or only those in `PROGRAMS`).
2. It shows their name and version.
3. On your choice, it starts the program. The output of the program is shown, then the menu comes back.

If `dialog` is missing, `--list` reports it with the `[ATTN]` mark: the text menu still works.

## Configuration

Files read, in this order (the last one wins): `/etc/default/app-default.conf` (common), `/etc/default/admin-menu.conf`, `~/.app-default.conf`, then `~/.admin-menu.conf`. `-c FILE` reads only that file. The program states which files it read.

Main keys:

- `LANGUAGE`: `auto`, `fr` or `en`.
- `PROGRAMS`: programs to offer, separated by spaces (empty: all).
- `VERBOSE`: `yes` shows each command started.

`--config-merge` rewrites the configuration file from the new template, keeping your values, and saves a copy of the old file.

## All options

<!-- AIDE:DEBUT -->
```text
Usage: admin-menu.sh [OPTION]...
One menu for the administration programs of the repository (those that have --menu).

Options (sorted alphabetically):
  --changelog              change log of this program
  -c, --config FILE        this configuration file ONLY (default: /etc/default/admin-menu.conf, then ~/.admin-menu.conf)
  --config-merge           rewrite the configuration file from the NEW default configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then exit
  -h, --help               show this help and exit
  --install-dialog         install dialog (apt) if missing, without asking
  --lang LANG              language of the messages: fr or en (otherwise ADMIN_MENU_LANG, NGINX_TOOLS_LANG, LANGUAGE, the locale); passed to the programs started
  --list                   list the programs that have --menu, their version and the state of dialog
  --report-err             error report to copy and paste at the end
  --theme N                color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (THEME in the configuration)
  -v, --verbose            print each command launched (passed to the programs)
  --version                show the version and exit

Configuration (keys, one per line):
  LANGUAGE=auto   en, fr or auto
  PROGRAMS=       programs to offer, separated by spaces (empty: all)
  VERBOSE=no      yes: print each command launched
```
<!-- AIDE:FIN -->
