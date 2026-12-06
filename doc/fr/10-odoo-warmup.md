# odoo-warmup.py - préchauffer les caches d'Odoo après un redémarrage

Après un redémarrage, les premiers visiteurs paient la compilation des assets, le chargement des registres et le rendu des pages. Ce programme charge à l'avance les pages publiques (dans chaque langue du site), les pages liées et les assets, puis, avec un identifiant d'administration, le client web, les menus et les principaux modèles. Il répète les appels d'administration en parallèle, car Odoo à plusieurs workers ne préchauffe qu'un processus par requête.

> **Droits** : un utilisateur ordinaire peut lancer le préchauffage (il ne fait que des requêtes HTTP). Écrire `/etc/default/odoo-warmup-pages.conf` et installer le service systemd demandent root ; sinon, les fichiers sont créés dans le dossier personnel.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Préchauffage de l'administration](#préchauffage-de-ladministration)
- [Plusieurs workers](#plusieurs-workers)
- [Options avancées (root)](#options-avancées-root)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
odoo-warmup.py                                        # préchauffe http://127.0.0.1:8069 (contourne nginx)
odoo-warmup.py --wait 300 --latest 5 --links 6 --site-languages fr,en
odoo-warmup.py --help
```

## Préchauffage de l'administration

Pour aller plus loin que les pages publiques, créer un utilisateur Odoo dédié et une clé d'API, enregistrée dans un fichier de droits 0600. Renseigner `LOGIN`, `KEY_FILE` et `DB` dans `/etc/default/odoo-warmup.conf`. Sans eux, seules les pages publiques sont préchauffées.

Les pages publiques supplémentaires se listent une par ligne dans `/etc/default/odoo-warmup-pages.conf` (créé au premier lancement).

## Plusieurs workers

Odoo compile les gabarits d'une page dans chaque worker, la première fois que ce worker la montre. Le programme demande donc les mêmes pages à plusieurs files en parallèle, chacune avec sa propre session (`--worker-lanes`). Par défaut, il y a une file pour deux workers : les autres restent libres pour les visiteurs qui arrivent. `0` désactive cette étape.

Avec le module serveur `rlq_preload_statics`, le processus principal d'Odoo dresse la liste des fichiers statiques avant de lancer les workers. Sans ce module, chaque fichier statique est demandé deux fois par worker.

Chaque préchauffage est noté dans `/var/lib/odoo-warmup/runs`. `app-log-live.py` résume ces requêtes en une ligne.

## Options avancées (root)

```bash
sudo odoo-warmup.py --systemd-install --service erplibre.service   # préchauffer après chaque démarrage de l'unité
sudo odoo-warmup.py --systemd-remove
```

- `--delay SECONDS` (avec `--systemd-install`) : attendre ce délai après le démarrage d'Odoo, 120 secondes par défaut.

## Toutes les options

{{HELP}}
