# admin-menu.sh - menu unique des programmes d'administration

Un seul point d'entrée pour les programmes du dépôt qui ont une option `--menu`. Le menu lit la liste de ces programmes, les lance avec les bons paramètres, puis revient au menu. Il est utile à un bénévole qui ne retient pas les noms des programmes.

- **Menu graphique** avec `dialog` quand il est installé ; **menu texte** sinon, avec le même contenu.
- **Aucune modification** : le menu ne fait que lancer les programmes. Chaque programme garde ses propres droits et ses propres confirmations.
- **Langue** : français ou anglais, selon la configuration ou la locale.

> **Droits** : le menu s'affiche pour tout utilisateur. Les programmes lancés demandent leurs propres droits (souvent root) ; le menu ne les contourne pas.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Ce que fait le menu](#ce-que-fait-le-menu)
- [Configuration](#configuration)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
admin-menu.sh --list                 # programmes du dépôt qui ont --menu, avec leur version
admin-menu.sh --install-dialog       # installe dialog (apt, root) pour un menu graphique
admin-menu.sh --report-err           # rapport d'erreurs à copier-coller en cas de problème
admin-menu.sh                        # ouvre le menu
```

## Ce que fait le menu

1. Il lit la liste des programmes qui déclarent `--menu` (ou seulement ceux de `PROGRAMS`).
2. Il affiche leur nom et leur version.
3. Au choix, il lance le programme. Le retour du programme est affiché, puis le menu revient.

Si `dialog` manque, `--list` le signale avec la mention `[ATTN]` : le menu texte fonctionne quand même.

## Configuration

Fichiers lus, dans cet ordre (le dernier l'emporte) : `/etc/default/app-default.conf` (commun), `/etc/default/admin-menu.conf`, `~/.app-default.conf`, puis `~/.admin-menu.conf`. `-c FILE` lit seulement ce fichier. Le programme indique les fichiers lus.

Clés importantes :

- `LANGUAGE` : `auto`, `fr` ou `en`.
- `PROGRAMS` : liste des programmes à proposer, séparés par des espaces (vide : tous).
- `VERBOSE` : `yes` affiche chaque commande lancée.

`--config-merge` réécrit le fichier de configuration d'après le nouveau modèle, en gardant vos valeurs, et enregistre une copie de l'ancien fichier.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
Usage : admin-menu.sh [OPTION]...
Menu unique des programmes d'administration du dépôt (ceux qui ont --menu).

Options (par ordre alphabétique) :
  --changelog              journal des modifications de ce programme
  -c, --config FILE        ce fichier de configuration SEUL (défaut : /etc/default/admin-menu.conf, puis ~/.admin-menu.conf)
  --config-merge           réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte
  -h, --help               affiche cette aide et quitte
  --install-dialog         installe dialog (apt) s'il manque, sans demander
  --lang LANG              langue des messages : fr ou en (sinon ADMIN_MENU_LANG, NGINX_TOOLS_LANG, LANGUAGE, la locale) ; transmise aux programmes lancés
  --list                   liste les programmes qui ont --menu, leur version et l'état de dialog
  --report-err             rapport d'erreurs à copier-coller à la fin
  --theme N                thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  -v, --verbose            affiche chaque commande lancée (transmise aux programmes)
  --version                affiche la version et quitte

Configuration (clés, une par ligne) :
  LANGUAGE=auto   en, fr ou auto
  PROGRAMS=       programmes à proposer, séparés par des espaces (vide : tous)
  VERBOSE=no      yes : afficher chaque commande lancée
```
<!-- AIDE:FIN -->
