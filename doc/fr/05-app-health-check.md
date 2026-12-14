# app-health-check.py - santé de nginx et de l'application

Sonde la pile web et affiche un état par contrôle : `[OK]`, `[ATTN]` ou `[FAIL]`. Il vérifie l'URL de santé de l'application (`/web/health` pour Odoo), les pages clés, le certificat TLS, les fichiers sensibles qui doivent être refusés, et le chemin du courriel d'alerte.

> **Droits** : un utilisateur ordinaire peut lancer les contrôles HTTP, les certificats et le courriel (`--check-email-dns`). Les contrôles de `nginx -t`, de PostgreSQL, de fail2ban et des journaux protégés demandent root. `--create-config` écrit dans `/etc/default` : root ; sans root, le fichier est créé dans le dossier personnel.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Configuration](#configuration)
- [Options avancées (root)](#options-avancées-root)
- [Exemples d'utilisation](#exemples-dutilisation)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

`--target` est obligatoire : `external` interroge le site par son nom public, `local` interroge le serveur lui-même.

```bash
app-health-check.py --target external             # le site, vu comme un visiteur
app-health-check.py --target external --report-err   # même chose, avec un rapport à copier-coller en cas de problème
app-health-check.py --check-email-dns             # relais SMTP, MX, SPF, DMARC, DKIM : affiche les enregistrements à ajouter
```

## Configuration

`app-health-check.py --create-config` détecte les valeurs de ce serveur (application, ports, noms) et écrit le fichier de configuration. Clés principales : `APP`, `LANGUAGE`, `TARGET`, `VERBOSE`. Le comportement propre à l'application vient du profil `apps/odoo.conf`, `apps/bbb.conf` ou `apps/yunohost.conf`. Sur BigBlueButton et YunoHost, si `ODOO_PUBLIC_HOST` est vide (variables d'Odoo mises en commentaire), le programme lit les noms `server_name` de `nginx -T` : YunoHost vérifie HSTS et le certificat TLS de chaque site, BigBlueButton se sert du premier nom. Sur Odoo, `ODOO_PUBLIC_HOST` reste obligatoire (`--create-config` le détecte).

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

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : répondre à la question « le site fonctionne-t-il pour un visiteur ? ». Le programme se comporte comme un visiteur, puis vérifie le certificat, les pages clés et les fichiers qui doivent rester cachés.

**Pas à pas** :

1. Quand un membre signale un problème, vérifier le site comme un visiteur :
   ```bash
   app-health-check.py --target external
   ```
2. Si un problème apparaît, produire un rapport à transmettre :
   ```bash
   app-health-check.py --target external --report-err
   ```
   Avant de publier ce rapport, ajoutez `--anonymize`.
3. Si les courriels d'alerte n'arrivent pas, vérifier les enregistrements DNS du courriel (lecture seule) :
   ```bash
   app-health-check.py --check-email-dns
   ```

**Comment lire** : `[OK]` est bon, `[ATTN]` demande une vérification, `[FAIL]` est une panne ou une faille.

### Administrateur Odoo (root)

**Vérifications locales**, qui voient ce que le visiteur ne voit pas (nginx, PostgreSQL, fail2ban) :

```bash
sudo app-health-check.py --target local
```

**Recréer la configuration** après un changement important (nouveau nom de domaine, nouvelle application) :

```bash
sudo app-health-check.py --create-config --force
```

Une copie de sauvegarde est faite avant l'écriture. Le fichier dans `/etc/default` est partagé par la suite de programmes : vérifiez ensuite les autres programmes.

**Tester le courriel d'alerte** :

```bash
sudo app-health-check.py --test-email
```

Attention : cette commande envoie un vrai courriel d'essai à l'adresse configurée. Prévenez l'équipe avant de la lancer, pour ne pas alarmer tout le monde.

**Bonne pratique** : après un changement de DNS ou de certificat, lancer `--target external` immédiatement, puis `--target local`.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : app-health-check.py [--anonymize] [--app NAME] [--changelog] [--changes]
                           [--check-email-dns] [-c FILE] [--config-merge] [--create-config [PATH]]
                           [--force] [-h] [--json] [--lang LANG] [--menu] [--report-err]
                           [--target {local,external}] [--test-email] [--theme N]
                           [--traversal-only] [-v] [--version]

Vérification de santé nginx + Odoo

options :
  --anonymize           Anonymise ce qui est affiché (adresses IP, courriels, identifiants,
                        jetons) par des pseudonymes stables ; clé ANONYMIZE
  --app NAME            Application derrière nginx (profil apps/NOM.conf : odoo, bbb…) — détectée
                        automatiquement par défaut
  --changelog           Affiche le journal des modifications (numéros de version en couleur dans
                        un terminal)
  --changes             Ajoute au rapport ce qui a changé depuis le passage précédent (nouvelles
                        pannes, contrôles résolus) ; chaque passage est enregistré
  --check-email-dns     Vérifier le courriel des alertes : relais SMTP, MX, SPF, DMARC, DKIM
                        (enregistrements à ajouter)
  -c, --config FILE     Ce fichier de config SEUL (defaut : /etc/default/app-health-check.conf,
                        puis ~/.app-health-check.conf ; options de la ligne de commande dans le
                        fichier : APP, LANGUAGE, TARGET, VERBOSE)
  --config-merge        Rewrite the configuration file depuis the NEW default configuration
                        (example of the current language), keeping the values set in the file read
                        until now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with
                        -c: that file only). Then exit
  --create-config [PATH]
                        Crée le fichier de configuration en détectant les valeurs sur ce serveur
                        (défaut : /etc/default/app-health-check.conf)
  --force               Avec --create-config : remplace un fichier existant (copie de sauvegarde
                        faite)
  -h, --help            affiche cette aide et quitte
  --json                Affiche les résultats en JSON sur la sortie standard (le texte lisible va
                        sur la sortie d'erreur)
  --lang LANG           Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --menu                menu interactif des opérations courantes (dialog si installé ; terminal
                        requis)
  --report-err          Afficher à la fin un rapport d'erreurs à copier-coller (programme,
                        version, serveur, échecs, avertissements)
  --target {local,external}
                        Mode de connexion (obligatoire, sauf avec --create-config)
  --test-email          Vérifications DNS du courriel, puis envoi réel d'un courriel de test
  --theme N             Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond
                        sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond
                        clair, contraste élevé (THEME dans le fichier de configuration ou dans
                        app-default.conf)
  --traversal-only      Only the traversal test of the query string (--target required): one line
                        [OK] or [FAIL]; run by nginx-hardening.sh --update
  -v, --verbose         Affiche la version Odoo, la base de données, et chaque requête HTTP
  --version             affiche la version et quitte
```
<!-- AIDE:FIN -->
