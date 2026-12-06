# yunohost-check.sh - functional tests of the YunoHost applications

Checks that the applications of a YunoHost server answer. By default, the program queries each application **on the server itself**, connecting to 127.0.0.1 with the application's domain name. In external mode, it goes through the public addresses.

- **HTTP codes**: an application is alive if its code is in `EXPECT_CODES`.
- **Reference**: `--save` records the HTTP codes of each target; `--compare` reports what changed since.
- **Certificates** (external mode): failure if a certificate expires in fewer than `CERT_ALERT_DAYS` days.
- **Read only**: the program changes no application.

> **Rights**: the internal mode runs on the YunoHost server, preferably as root. The external mode queries the public addresses.

## Contents

- [Getting started](#getting-started)
- [Internal and external modes](#internal-and-external-modes)
- [Reference and comparison](#reference-and-comparison)
- [Exit codes](#exit-codes)
- [All options](#all-options)

## Getting started

```bash
sudo yunohost-check.sh                               # all tests, internal mode
sudo yunohost-check.sh --list /tmp/apps.tsv          # lists the applications (name, id, domain, path)
sudo yunohost-check.sh --save /var/lib/yc/ref.tsv    # records the HTTP codes as the reference
sudo yunohost-check.sh --compare /var/lib/yc/ref.tsv # reports the changes since the reference
```

## Internal and external modes

- **Internal** (`--internal`, default): each application is reached on 127.0.0.1, with its domain name. This tests the server without going through the Internet.
- **External** (`--external`): the targets come from a TSV file (`--targets`, produced by `--list`) and are reached by their public address. This is a visitor's view.

The delay per request is `--timeout N` (15 seconds by default, key `TIMEOUT`).

## Reference and comparison

```bash
sudo yunohost-check.sh --save ref.tsv        # overwrites the reference with the current codes
sudo yunohost-check.sh --compare ref.tsv     # reports what changed since the reference
```

Run `--save` right after a successful update: the next comparison will show the differences.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | everything is OK |
| 1 | at least one failure |
| 2 | usage error, or unreadable file |

## Configuration

Files read, in this order (the last one wins): `/etc/default/yunohost-check.conf`, then `/root/.yunohost-check.conf`. The command line wins over both.

- `TIMEOUT`: delay per request, in seconds.
- `EXPECT_CODES`: HTTP codes considered alive (space-separated list).
- `CERT_ALERT_DAYS`: failure if a certificate expires in fewer than N days (external mode).

## All options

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
