# nginx-link-page.sh - public link pages on the Odoo site

Builds and installs one or more **link pages** (a "link tree" style page) on the Odoo site, from a single configuration file. The pages are served by nginx; their content (titles, icons, links, colours) comes from the file.

- **Check first**: `--check` validates the configuration and writes nothing. An unknown key is refused.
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
sudo nginx-link-page.sh --init           # creates /etc/default/nginx-link-page.conf from the template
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
Usage : nginx-link-page.sh [OPTION]...
Construit et installe une ou plusieurs pages de liens sur le site Odoo, a partir du fichier de configuration.
Builds and installs one or more link pages on the Odoo site, from the configuration file.

Options (ordre alphabetique / alphabetical order) :
  --changelog                affiche le journal des modifications / show the change log
  --check                    verifie la configuration, n'ecrit rien (defaut) / check only, writes nothing (default)
  --check-links              demande chaque adresse des liens et signale les liens morts (404, sans réponse...) / request every link address and report the dead links (404, no answer...)
  --clicks                   comme --stats / same as --stats
  -c, --config FILE          lit SEUL ce fichier / read ONLY this file
  --config-merge             verifie la configuration (refus s'il y a un probleme), la reecrit d'apres le nouveau modele en gardant ses valeurs (copie FICHIER.bak-...), puis quitte / checks the configuration (refused when there is a problem), rewrites it from the new template, keeping its values (copy FILE.bak-...), then exit
  -h, --help                 affiche cette aide / show this help
  --init                     cree la configuration depuis le modele / create the configuration from the template
  --lang LANG                langue des messages : fr ou en / message language: fr or en
  --menu                     menu interactif des opérations courantes (dialog si installé ; terminal requis) / interactive menu of the common operations (dialog if installed; terminal required)
  --password GROUP USER      ajoute ou change le mot de passe de USER dans le groupe d'accès GROUP (LINK_n_ACCESS) ; saisie cachée, deux fois, 12 caractères au moins (root) / add or change the password of USER in the access group GROUP (LINK_n_ACCESS); hidden input, twice, 12 characters at least (root)
  --password-delete GROUP USER retire USER du groupe d'accès GROUP (root) / remove USER from the access group GROUP (root)
  --password-list            groupes d'accès et leurs comptes (jamais les mots de passe) / access groups and their accounts (never the passwords)
  --report-err               rapport d'erreurs à copier-coller à la fin / error report to copy and paste at the end
  --rollback                 remet les pages et le fragment nginx d'avant le dernier --update / put back the pages and the nginx snippet of before the last --update
  --stats                    visites (provenance, par jour) et clics de chaque lien, lus dans les journaux d'accès de nginx / visits (origin, per day) and clicks of each link, read in the nginx access logs
  --theme N                  thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration) / color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (THEME in the configuration)
  --update                   installe ou met a jour les pages, et les paquets qui manquent : git, curl, python3, qrencode (root, confirmation) / install or update the pages, and the missing packages: git, curl, python3, qrencode (root, asks first)
  -v, --verbose              affiche chaque commande externe lancée / show each external command run
  --version                  affiche la version / show the version
  --yes                      avec --update : sans question / with --update: no question


Cles / keys (voir doc/fr/nginx-link-page.conf.example, section 5 / see doc/en/nginx-link-page.conf.example, section 5) :
  SITE_* (contenu partage / shared content), LINK_n_* (liens / links : ICON, ICON_DARK, LABEL, LABEL_EN, MENU, PAGES, URL),
  PAGE_n_* (ACCENT, AVATAR, BUTTONS, DIR, ENABLED, ENGINE, LANGUAGES, PATH, SCRIPT, SHARE, SWITCH, THEME, THEMES, TITLE,
  TITLE_EN : une page par bloc / one page per block) ; une clé inconnue est refusée / an unknown key is refused
```
<!-- AIDE:FIN -->
