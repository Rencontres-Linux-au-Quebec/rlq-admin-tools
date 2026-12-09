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
Construit et installe une ou plusieurs pages de liens sur le site Odoo, à partir du fichier de configuration.

Options (ordre alphabétique) :
  --changelog                affiche le journal des modifications
  --check                    vérifie la configuration, n'écrit rien (défaut)
  --check-links              demande chaque adresse des liens et signale les liens morts (404, sans réponse...)
  --clicks                   comme --stats
  -c, --config FILE          lit SEUL ce fichier
  --config-merge             vérifie la configuration (refus s'il y a un problème), la réécrit d'après le nouveau modèle en gardant ses valeurs (copie FICHIER.bak-...), puis quitte
  -h, --help                 affiche cette aide
  --init                     crée la configuration depuis le modèle
  --lang LANG                langue des messages : fr ou en
  --menu                     menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --password GROUP USER      ajoute ou change le mot de passe de USER dans le groupe d'accès GROUP (LINK_n_ACCESS) ; saisie cachée, deux fois, 12 caractères au moins (root)
  --password-delete GROUP USER retire USER du groupe d'accès GROUP (root)
  --password-list            groupes d'accès et leurs comptes (jamais les mots de passe)
  --report-err               rapport d'erreurs à copier-coller à la fin
  --rollback                 remet les pages et le fragment nginx d'avant le dernier --update
  --stats                    visites (provenance, par jour) et clics de chaque lien, lus dans les journaux d'accès de nginx
  --theme N                  thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  --update                   installe ou met à jour les pages, et les paquets qui manquent : git, curl, python3, qrencode (root, confirmation)
  -v, --verbose              affiche chaque commande externe lancée
  --version                  affiche la version
  --yes                      avec --update : sans question


Clés (voir doc/fr/nginx-link-page.conf.example, section 5) :
  SITE_* (contenu partagé), LINK_n_* (liens : ICON, ICON_DARK, LABEL, LABEL_EN, MENU, PAGES, URL),
  PAGE_n_* (ACCENT, AVATAR, BUTTONS, DIR, ENABLED, ENGINE, LANGUAGES, PATH, SCRIPT, SHARE, SWITCH, THEME, THEMES, TITLE,
  TITLE_EN : une page par bloc) ; une clé inconnue est refusée
```
<!-- AIDE:FIN -->
