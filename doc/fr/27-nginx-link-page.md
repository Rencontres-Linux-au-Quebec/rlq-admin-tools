# nginx-link-page.sh - pages de liens publiques sur le site Odoo

Construit et installe une ou plusieurs **pages de liens** (style « arbre de liens ») sur le site Odoo, à partir d'un seul fichier de configuration. Les pages sont servies par nginx ; leur contenu (titres, icônes, liens, couleurs) vient du fichier.

- **Vérification d'abord** : `--check` valide la configuration et n'écrit rien. Une clé inconnue est refusée. Une configuration dont toutes les lignes sont en commentaire n'est pas une erreur (rien à faire), sauf si des pages sont déjà installées.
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
sudo nginx-link-page.sh --create-config   # crée /etc/default/nginx-link-page.conf depuis le modèle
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
Construit et installe une ou plusieurs pages de liens sur le site Odoo, à partir du fichier de configuration.

Options (ordre alphabétique) :
  --changelog                affiche le journal des modifications
  --check                    vérifie la configuration, n'écrit rien (défaut)
  --check-links              demande chaque adresse des liens et signale les liens morts (404, sans réponse...)
  --clicks                   comme --stats
  -c, --config FILE          lit SEUL ce fichier
  --config-merge             vérifie la configuration (refus s'il y a un problème), la réécrit d'après le nouveau modèle en gardant ses valeurs (copie FICHIER.bak-...), puis quitte
  -h, --help                 affiche cette aide
  --create-config            crée la configuration depuis le modèle (ancien nom --init, accepté)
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
