# yunohost-check.sh - tests fonctionnels des applications YunoHost

Vérifie que les applications d'un serveur YunoHost répondent. Par défaut, le programme interroge chaque application **sur le serveur même**, en joignant 127.0.0.1 avec le nom de domaine de l'application. En mode externe, il passe par les adresses publiques.

- **Codes HTTP** : une application est vivante si son code est dans `EXPECT_CODES`.
- **Référence** : `--save` enregistre les codes HTTP de chaque cible ; `--compare` signale ce qui a changé depuis.
- **Certificats** (mode externe) : échec si un certificat expire dans moins de `CERT_ALERT_DAYS` jours.
- **Lecture seule** : le programme ne modifie aucune application.

> **Droits** : le mode interne s'exécute sur le serveur YunoHost, en root de préférence. Le mode externe interroge les adresses publiques.

## Sommaire

- [Pour commencer](#pour-commencer)
- [Mode interne et mode externe](#mode-interne-et-mode-externe)
- [Référence et comparaison](#référence-et-comparaison)
- [Codes de sortie](#codes-de-sortie)
- [Toutes les options](#toutes-les-options)

## Pour commencer

```bash
sudo yunohost-check.sh                               # tous les tests, en mode interne
sudo yunohost-check.sh --list /tmp/apps.tsv          # liste les applications (nom, id, domaine, chemin)
sudo yunohost-check.sh --save /var/lib/yc/ref.tsv    # enregistre les codes HTTP comme référence
sudo yunohost-check.sh --compare /var/lib/yc/ref.tsv # signale les changements depuis la référence
```

## Mode interne et mode externe

- **Interne** (`--internal`, défaut) : chaque application est jointe sur 127.0.0.1, avec son nom de domaine. Cela teste le serveur sans passer par Internet.
- **Externe** (`--external`) : les cibles viennent d'un fichier TSV (`--targets`, produit par `--list`) et sont jointes par leur adresse publique. C'est la vue d'un visiteur.

Le délai par requête est `--timeout N` (15 secondes par défaut, clé `TIMEOUT`).

## Référence et comparaison

```bash
sudo yunohost-check.sh --save ref.tsv        # écrase la référence avec les codes actuels
sudo yunohost-check.sh --compare ref.tsv     # signale ce qui a changé depuis la référence
```

Faites `--save` juste après une mise à jour réussie : la comparaison suivante montrera les écarts.

## Codes de sortie

| Code | Signification |
|---|---|
| 0 | tout est OK |
| 1 | au moins un échec |
| 2 | erreur d'usage, ou fichier illisible |

## Configuration

Fichiers lus, dans cet ordre (le dernier l'emporte) : `/etc/default/yunohost-check.conf`, puis `/root/.yunohost-check.conf`. La ligne de commande l'emporte sur les deux.

- `TIMEOUT` : délai par requête, en secondes.
- `EXPECT_CODES` : codes HTTP considérés comme vivants (liste séparée par des espaces).
- `CERT_ALERT_DAYS` : échec si le certificat expire dans moins de N jours (mode externe).

## Toutes les options

<!-- AIDE:DEBUT -->
```text
Tests fonctionnels des applications YunoHost. Par défaut : mode interne, sur le serveur.

Options (par ordre alphabétique) :
  --changelog                  affiche le journal des modifications de ce programme
  --compare FICHIER            compare les codes HTTP à ceux enregistrés par --save ; signale les changements
  --external                   mode externe : joint les applications par leur nom public (avec --targets)
  --help                       affiche cette aide
  --internal                   mode interne : joint les applications sur 127.0.0.1 avec leur nom de domaine (défaut)
  --list FICHIER               écrit la liste des applications (TSV : nom, id, domaine, chemin) puis quitte
  --report-err                 ajoute en fin d'exécution un sommaire à copier-coller pour un diagnostic
  --save FICHIER               enregistre le code HTTP de chaque cible (base de comparaison, écrasée)
  --targets FICHIER            liste TSV (domaine, chemin) pour --external (produite par --list)
  --timeout N                  délai par requête en secondes (défaut : 15 ; clé TIMEOUT)
  --version                    affiche la version du programme

  TIMEOUT          délai par requête (secondes)
  EXPECT_CODES     codes HTTP considérés comme vivants (liste séparée par des espaces)
  CERT_ALERT_DAYS  échec si le certificat expire dans moins de N jours (mode externe)

Codes de sortie : 0 tout est OK ; 1 au moins un échec ; 2 usage ou fichier illisible.
```
<!-- AIDE:FIN -->
