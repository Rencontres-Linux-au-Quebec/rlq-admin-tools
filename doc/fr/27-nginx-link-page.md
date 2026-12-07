# nginx-link-page.sh - pages de liens publiques sur le site Odoo

Construit et installe une ou plusieurs **pages de liens** (style « arbre de liens ») sur le site Odoo, à partir d'un seul fichier de configuration. Les pages sont servies par nginx ; leur contenu (titres, icônes, liens, couleurs) vient du fichier.

- **Vérification d'abord** : `--check` valide la configuration et n'écrit rien. Une clé inconnue est refusée.
- **Pages protégées** : un groupe d'accès (`LINK_n_ACCESS`) peut exiger une connexion Odoo. La vérification passe par le module Odoo `rlq_session_check` (route `/rlq/session/check`), que nginx interroge avant de servir la page.
- **Statistiques** : `--stats` lit les journaux d'accès de nginx et compte les visites (provenance, par jour) et les clics de chaque lien.
- **Retour arrière** : `--rollback` remet les pages et le fragment nginx d'avant la dernière mise à jour.

> **Droits** : `--update`, `--password` et `--password-delete` demandent root ; `--update` demande confirmation, sauf avec `--yes`. `--rollback` remet les fichiers du serveur en place : à faire avec la même prudence.

## Sommaire

- [Pour commencer](#pour-commencer)
- [Mise en place](#mise-en-place)
- [Mots de passe des groupes d'accès](#mots-de-passe-des-groupes-daccès)
- [Statistiques et liens morts](#statistiques-et-liens-morts)
- [Toutes les options](#toutes-les-options)

## Pour commencer

```bash
sudo nginx-link-page.sh --init           # crée /etc/default/nginx-link-page.conf depuis le modèle
sudo nginx-link-page.sh --check          # vérifie la configuration, n'écrit rien
sudo nginx-link-page.sh --update --yes   # installe les pages et recharge nginx
```

Le modèle commenté est `nginx-link-page.conf.example`. Rien n'est lu tant qu'une ligne n'est pas décommentée.

## Mise en place

Les clés se regroupent en trois familles :

- `SITE_*` : contenu partagé (le titre `SITE_TITLE` est obligatoire, `SITE_BASE_URL` est facultatif).
- `LINK_n_*` : un lien. `LINK_n_LABEL`, `LINK_n_URL`, `LINK_n_ICON` (une icône `builtin:NOM` ou une image `https://`), et `LINK_n_ACCESS` pour un lien réservé à un groupe.
- `PAGE_n_*` : une page. `PAGE_n_PATH` (par exemple `/liens/`), `PAGE_n_TITLE`, `PAGE_n_THEME`, et la liste des liens qu'elle affiche.

Les numéros doivent se suivre sans trou (`LINK_1`, `LINK_2`...). Une adresse commence par `https://`, ou est un chemin relatif quand `SITE_BASE_URL` est donné.

## Mots de passe des groupes d'accès

Un groupe d'accès protégé par mot de passe est géré ainsi (root, saisie cachée, 12 caractères au moins) :

```bash
sudo nginx-link-page.sh --password GROUPE UTILISATEUR   # ajoute ou change le mot de passe
sudo nginx-link-page.sh --password-list                  # groupes et comptes, jamais les mots de passe
sudo nginx-link-page.sh --password-delete GROUPE UTILISATEUR
```

## Statistiques et liens morts

```bash
sudo nginx-link-page.sh --stats          # visites et clics, lus dans les journaux de nginx
sudo nginx-link-page.sh --check-links    # demande chaque adresse et signale les liens morts (404, sans réponse)
```

`--check-links` envoie une requête à chaque adresse de lien : le faire après une migration, pas à chaque minute.

## Toutes les options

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
