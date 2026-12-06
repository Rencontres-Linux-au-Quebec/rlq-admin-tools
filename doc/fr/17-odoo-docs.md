# odoo-docs.py - publier cette documentation

Écrit la documentation (`doc/en` et `doc/fr`) **dans Odoo lui-même** ou en fichiers Markdown, pour qu'elle reste à jour avec les programmes : chaque page contient le vrai `--help` de son programme. Trois cibles, choisies avec `--target` :

| Cible | Où | Prérequis |
|---|---|---|
| `wiki` | pages du module OCA **document_page** : catégorie racine, puis *English* et *Français*, une page par document | module `document_page` installé ; clé d'API |
| `website` | pages du site web `/docs/<langue>/<page>` | module `website` installé ; clé d'API |
| `markdown` | un fichier `.md` par page et par langue, dans un dossier (`--output`) | aucune connexion à Odoo |

> **Droits** : aucun droit système n'est nécessaire. La configuration vit dans le dossier personnel (`~/.odoo-docs.conf`, droits 600). Une configuration partagée dans `/etc/default` demande root.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Validation avant d'écrire](#validation-avant-décrire)
- [Configuration](#configuration)
- [Options avancées](#options-avancées)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
odoo-docs.py --target markdown                   # écrit les fichiers Markdown dans ./odoo-docs-markdown
odoo-docs.py --target markdown --output ~/doc-md --dry-run   # montre les fichiers sans les écrire
odoo-docs.py --check --target wiki               # valide seulement : rien n'est publié
odoo-docs.py --target wiki --dry-run             # montre ce qui serait créé ou mis à jour
odoo-docs.py --target wiki                       # publie (idempotent : à relancer à chaque version)
odoo-docs.py --target website                    # même contenu en pages du site web
```

Le dossier `odoo-docs-markdown/fr/` contient les pages françaises, nommées comme les sources (`02-nginx-log-audit.md`) : les liens entre pages fonctionnent donc aussi dans ce dossier.

## Validation avant d'écrire

Avant d'écrire dans le wiki, le programme vérifie que `document_page` est **installé et fonctionne** : état du module et sa version, modèles, champs, droits d'écriture du compte, puis un essai réel sur une catégorie et une page temporaires (création, modification, relecture, historique, suppression). `--dry-run` saute l'essai d'écriture.

## Configuration

`~/.odoo-docs.conf` (ou `/etc/default/odoo-docs.conf` en root). Clés : `API_KEY`, `DB`, `DOCS_DIR`, `LANGUAGE`, `LOGIN`, `ROOT`, `TARGET`, `URL`. Le modèle est `doc/odoo-docs.conf.example`. La clé d'API peut aussi venir de la variable `ODOO_API_KEY`.

Les mises à jour sont idempotentes : une page est trouvée par nom et catégorie parente, et réécrite seulement si son contenu a changé.

## Options avancées

Le programme ne demande aucun rôle sudo. Pour publier dans le wiki, le compte Odoo doit avoir les droits d'écriture sur `document_page` ; la clé d'API est liée à ce compte.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : odoo-docs.py [--anonymize] [--api-url URL] [--changelog] [--check] [-c FILE]
                    [--config-merge] [--db NAME] [--docs-dir DIR] [--dry-run] [-h] [--lang LANG]
                    [--login USER] [--menu] [--output DIR] [--report-err] [--root NAME]
                    [--target wiki|website|markdown] [--version]

Publie la documentation de la suite (doc/en, doc/fr) dans Odoo : wiki du module document_page
(OCA) ou pages du site web.

options :
  --anonymize           Anonymise ce qui est affiché (adresses IP, courriels, identifiants,
                        jetons) par des pseudonymes stables ; clé ANONYMIZE
  --api-url URL         Adresse d'Odoo (ex. https://erp.exemple.org) ; clé URL du fichier de
                        configuration
  --changelog           Affiche le journal des modifications
  --check               Valide seulement : connexion, module installé et FONCTIONNEL (essai réel
                        de création, relecture et suppression d'une page temporaire), sans rien
                        publier
  -c, --config FILE     Fichier de configuration à lire SEUL (sinon : /etc/default/odoo-docs.conf,
                        puis le fichier personnel .odoo-docs.conf ; options en MAJUSCULES :
                        API_KEY, DB, DOCS_DIR, LANGUAGE, LOGIN, ROOT, TARGET, URL)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --db NAME             Base de données d'Odoo
  --docs-dir DIR        Dossier des sources de la documentation (défaut : /home/claude/rlq-admin-
                        tools/doc)
  --dry-run             Valide et montre ce qui serait créé ou mis à jour, sans rien écrire (pas
                        d'essai d'écriture)
  -h, --help            affiche cette aide et quitte
  --lang LANG           Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --login USER          Compte Odoo propriétaire de la clé API
  --menu                menu interactif des opérations courantes (dialog si installé ; terminal
                        requis)
  --output DIR          With --target markdown: folder receiving the Markdown files, one sub-
                        folder per language (default: ./odoo-docs-markdown)
  --report-err          Afficher à la fin un rapport d'erreurs à copier-coller (programme,
                        version, serveur, échecs, avertissements)
  --root NAME           Avec --target wiki : catégorie racine du wiki (défaut : nginx-tools)
  --target wiki|website|markdown
                        Où écrire : wiki (pages du module document_page, OCA knowledge), website
                        (pages du site web, /docs/<langue>/<page>) ou markdown (fichiers Markdown
                        dans un dossier, voir --output ; aucune connexion à Odoo)
  --version             affiche la version et quitte
```
<!-- AIDE:FIN -->
