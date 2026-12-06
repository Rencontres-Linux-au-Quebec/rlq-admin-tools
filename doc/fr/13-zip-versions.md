# zip-versions.py - versions contenues dans les archives livrées

Lit des archives `.zip` **sans les extraire** et indique les versions des programmes, de la configuration et des modules Odoo qu'elles contiennent. Il désigne l'archive la plus récente de chaque type, et vérifie que le **nom** et le **contenu** d'une archive concordent (même majeur et mineur).

> **Droits** : **entièrement utilisable sans root**, il lit des fichiers `.zip`. Une comparaison avec une installation (`--installed`, `--nginx-dir`) peut demander root si certains dossiers ne sont pas lisibles.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Nom des archives](#nom-des-archives)
- [Comparer avec ce qui est installé](#comparer-avec-ce-qui-est-installé)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
zip-versions.py ~/Téléchargements            # section « ARCHIVES À JOINDRE » : ce qu'il faut envoyer au serveur
zip-versions.py --help
```

## Nom des archives

Le nom est le nom du programme, puis `MAJEUR.MINEUR`, sans la date : `nginx-tools.1.111.zip`, `nginx-tools-tests.1.170.zip`, `rlq_survey_report.18.0.1.107.0.zip`. Le dossier de premier niveau n'a **aucune version** (`nginx-tools/`).

Déployez toujours l'archive des programmes et celle des tests **ensemble**, avec le même majeur et mineur : une suite de tests ancienne ne doit jamais tester de nouveaux programmes.

## Comparer avec ce qui est installé

```bash
zip-versions.py --installed /root/scripts --nginx-dir /etc/nginx
```

Le programme compare les versions installées avec celles des archives, pour voir ce qui reste à mettre à jour.

## Toutes les options

{{HELP}}
