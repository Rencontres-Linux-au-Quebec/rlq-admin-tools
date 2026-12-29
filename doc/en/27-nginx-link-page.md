# nginx-link-page.sh - public link pages on the Odoo site

Builds and installs one or more **link pages** (a "link tree" style page) on the Odoo site, from a single configuration file. The pages are served by nginx; their content (titles, icons, links, colours) comes from the file.

- **Check first**: `--check` validates the configuration and writes nothing. An unknown key is refused. A configuration whose lines are all comments is not an error (nothing to do), unless pages are already installed.
- **Protected pages**: an access group (`LINK_n_ACCESS`) can require an Odoo sign-in. The check goes through the Odoo module `rlq_session_check` (route `/rlq/session/check`), which nginx queries before serving the page.
- **Statistics**: `--stats` reads the nginx access logs and counts visits (origin, per day) and clicks on each link.
- **Rollback**: `--rollback` puts back the pages and the nginx snippet from before the last update.

> **Rights**: `--update`, `--password` and `--password-delete` require root; `--update` asks for confirmation unless `--yes` is given. `--rollback` puts server files back in place: use it with the same care.

## Contents

- [Getting started](#getting-started)
- [Setting up](#setting-up)
- [Passwords of the access groups](#passwords-of-the-access-groups)
- [Statistics and dead links](#statistics-and-dead-links)
- [All options](#all-options)

## Getting started

```bash
sudo nginx-link-page.sh --create-config   # creates /etc/default/nginx-link-page.conf from the template
sudo nginx-link-page.sh --check          # checks the configuration, writes nothing
sudo nginx-link-page.sh --update --yes   # installs the pages and reloads nginx
```

The commented template is `nginx-link-page.conf.example`. Nothing is read until a line is uncommented.

## Setting up

The keys fall into three families:

- `SITE_*`: shared content (`SITE_TITLE` is required, `SITE_BASE_URL` is optional).
- `LINK_n_*`: one link. `LINK_n_LABEL`, `LINK_n_URL`, `LINK_n_ICON` (an icon `builtin:NAME` or an `https://` image), and `LINK_n_ACCESS` for a link reserved to a group.
- `PAGE_n_*`: one page. `PAGE_n_PATH` (for example `/liens/`), `PAGE_n_TITLE`, `PAGE_n_THEME`, and the list of links it shows.

Numbers must follow each other without a gap (`LINK_1`, `LINK_2`...). An address starts with `https://`, or is a relative path when `SITE_BASE_URL` is given.

## Passwords of the access groups

A password-protected access group is managed like this (root, hidden input, 12 characters at least):

```bash
sudo nginx-link-page.sh --password GROUP USER      # adds or changes the password
sudo nginx-link-page.sh --password-list            # groups and accounts, never the passwords
sudo nginx-link-page.sh --password-delete GROUP USER
```

## Statistics and dead links

```bash
sudo nginx-link-page.sh --stats          # visits and clicks, read from the nginx logs
sudo nginx-link-page.sh --check-links    # requests each link address and reports dead links (404, no answer)
```

`--check-links` sends a request to each link address: run it after a migration, not every minute.

## All options

<!-- AIDE:DEBUT -->
```text
Usage: nginx-link-page.sh [OPTION]...
Builds and installs one or more link pages on the Odoo site, from the configuration file.

Options (alphabetical order):
  --changelog                show the change log
  --check                    check the configuration, writes nothing (default)
  --check-links              request every link address and report the dead links (404, no answer...)
  --clicks                   same as --stats
  -c, --config FILE          read ONLY this file
  --config-merge             check the configuration (refused when there is a problem), rewrite it from the new template keeping its values (copy FILE.bak-...), then exit
  -h, --help                 show this help
  --create-config            create the configuration from the template (old name --init, still accepted)
  --lang LANG                message language: fr or en
  --menu                     interactive menu of the common operations (dialog if installed; terminal required)
  --password GROUP USER      add or change the password of USER in the access group GROUP (LINK_n_ACCESS); hidden input, twice, 12 characters at least (root)
  --password-delete GROUP USER remove USER from the access group GROUP (root)
  --password-list            access groups and their accounts (never the passwords)
  --report-err               error report to copy and paste at the end
  --rollback                 put back the pages and the nginx snippet of before the last --update
  --stats                    visits (origin, per day) and clicks of each link, read in the nginx access logs
  --theme N                  color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (THEME in the configuration)
  --update                   install or update the pages, and the missing packages: git, curl, python3, qrencode (root, confirmation)
  -v, --verbose              show each external command run
  --version                  show the version
  --yes                      with --update: no question


Keys (see doc/en/nginx-link-page.conf.example, section 5):
  SITE_* (shared content), LINK_n_* (links: ICON, ICON_DARK, LABEL, LABEL_EN, MENU, PAGES, URL),
  PAGE_n_* (ACCENT, AVATAR, BUTTONS, DIR, ENABLED, ENGINE, LANGUAGES, PATH, SCRIPT, SHARE, SWITCH, THEME, THEMES, TITLE,
  TITLE_EN: one page per block); an unknown key is refused
```
<!-- AIDE:FIN -->
