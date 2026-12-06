# app-health-check.py - santé de nginx et de l'application

Sonde la pile web et affiche un état par contrôle : `[OK]`, `[ATTN]` ou `[FAIL]`. Il vérifie l'URL de santé de l'application (`/web/health` pour Odoo), les pages clés, le certificat TLS, les fichiers sensibles qui doivent être refusés, et le chemin du courriel d'alerte.

> **Droits** : un utilisateur ordinaire peut lancer les contrôles HTTP, les certificats et le courriel (`--check-email-dns`). Les contrôles de `nginx -t`, de PostgreSQL, de fail2ban et des journaux protégés demandent root. `--create-config` écrit dans `/etc/default` : root ; sans root, le fichier est créé dans le dossier personnel.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Configuration](#configuration)
- [Options avancées (root)](#options-avancées-root)
- [Exemples d'utilisation](#exemples-dutilisation)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

`--target` est obligatoire : `external` interroge le site par son nom public, `local` interroge le serveur lui-même.

```bash
app-health-check.py --target external             # le site, vu comme un visiteur
app-health-check.py --target external --report-err   # même chose, avec un rapport à copier-coller en cas de problème
app-health-check.py --check-email-dns             # relais SMTP, MX, SPF, DMARC, DKIM : affiche les enregistrements à ajouter
```

## Configuration

`app-health-check.py --create-config` détecte les valeurs de ce serveur (application, ports, noms) et écrit le fichier de configuration. Clés principales : `APP`, `LANGUAGE`, `TARGET`, `VERBOSE`. Le comportement propre à l'application vient du profil `apps/odoo.conf`, `apps/bbb.conf` ou `apps/yunohost.conf`.

## Options avancées (root)

```bash
sudo app-health-check.py --target local           # contrôles locaux : nginx -t, PostgreSQL, fail2ban
sudo app-health-check.py --create-config --force  # refait la configuration (copie de sauvegarde faite)
sudo app-health-check.py --test-email             # contrôles DNS du courriel, puis envoi réel d'un courriel d'essai
```

## Exemples d'utilisation

### Scénario 1 : le site semble lent ou inaccessible

```bash
app-health-check.py --target external --report-err
```

Le rapport liste les contrôles en échec. Le joindre à la demande d'aide avec `--report-err` (ajouter `--anonymize` avant de publier).

### Scénario 2 : les courriels d'alerte n'arrivent pas

```bash
app-health-check.py --check-email-dns
sudo app-health-check.py --test-email
```

## Toutes les options

{{HELP}}
