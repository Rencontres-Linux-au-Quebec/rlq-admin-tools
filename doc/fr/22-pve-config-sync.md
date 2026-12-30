# pve-config-sync.py - fichiers communs de /etc/default vers chaque invité Proxmox

Envoie les fichiers de configuration communs de `/etc/default` de l'**hôte Proxmox** à chaque conteneur LXC et VM qui en a besoin.

> **Droits** : root, sur l'hôte Proxmox (rôle `rlq-admin-all`).

## Sommaire

- [Ce que fait le programme](#ce-que-fait-le-programme)
- [Pour commencer](#pour-commencer)
- [Options avancées (root)](#options-avancées-root)
- [Configuration](#configuration)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Ce que fait le programme

- Un fichier **absent** d'un invité y est installé, avec le même contenu et les mêmes droits : un fichier en mode 600 reste privé.
- Un fichier qui **existe** est **fusionné** : les entrées de l'hôte que l'invité n'a pas sont ajoutées à la fin. Une ligne `CLÉ=valeur` est comparée par sa clé ; une ligne d'une liste (par exemple une adresse de confiance) par son adresse. Les valeurs de l'invité sont gardées : nom de la base, réglages locaux.
- `--force` remplace plutôt le fichier de l'invité par celui de l'hôte.

Un fichier dont seuls les commentaires diffèrent est affiché `[OK]` (« mêmes réglages ») et n'est pas touché. Chaque fichier modifié est d'abord copié dans l'invité en `/etc/default/old-cfg/FICHIER.bak-AAAAMMJJ-HHMMSS`, et chaque changement est noté dans un historique (`--history`). Les conteneurs sont joints par `pct exec`, les VM par l'agent invité QEMU. Les invités arrêtés, les modèles et les VM Windows sont laissés de côté, avec la raison.

Quand la liste blanche, les lieux, les robots ou la liste des CMS ont changé dans un invité, la commande `APPLY_COMMAND` (par défaut `nginx-hardening.sh --update --yes`) y est lancée pour que nginx et fail2ban les prennent en compte. `--no-apply` l'évite.

`app-health-check.conf` mélange des réglages communs et des réglages d'un seul serveur (base, nom public, mot de passe de test). Seules ses clés communes sont envoyées (`NOTIFY_EMAIL_*`, `NOTIFY_NTFY_URL`, `NOTIFY_WEBHOOK_URL`, `SMTP_*`), et seulement si l'invité ne les a pas. Un invité qui utilise un autre relais SMTP ne reçoit pas les clés `SMTP_*`. `--force` ne remplace jamais ce fichier.

Le résultat est laissé dans chaque invité, pour l'indicateur `MAJ-CFG` d'[app-log-live.py](07-app-log-live.md) : à chaque synchronisation, ou avec `--check --mark` (ce que lance `pve-watch.py`).

## Pour commencer

```bash
sudo pve-config-sync.py                         # ce qui changerait dans chaque invité, puis la question
sudo pve-config-sync.py --check                 # rapport seulement (code de sortie 1 si un invité n'a pas tout)
sudo pve-config-sync.py --diff --guests 105     # les différences, valeurs secrètes masquées
```

## Options avancées (root)

```bash
sudo pve-config-sync.py --force --files nginx-tools-white-list.conf --guests 105,433
sudo pve-config-sync.py --install-timer         # chaque jour à 4 h 41, sans question
sudo pve-config-sync.py --history               # l'historique des changements
```

## Configuration

`/etc/default/pve-config-sync.conf`, puis `~/.pve-config-sync.conf`. Clés importantes : `FILES` (ce qui est envoyé), `GUESTS` et `EXCLUDE` (où), `APPLY_COMMAND`.

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : vous n'utilisez pas ce programme, il tourne sur l'hôte Proxmox. Il est utile de savoir ce qu'il fait, parce qu'il change les fichiers de configuration des conteneurs et des VM. Si vous changez une liste blanche, des lieux ou une liste de CMS, c'est lui qui la répand.

**Ce qu'il faut retenir** :

- Un fichier absent d'un invité y est installé ; un fichier présent est fusionné, sans écraser les valeurs propres à l'invité (nom de base, réglages locaux).
- Chaque modification laisse une copie de sauvegarde à côté du fichier, datée.
- Une modification de la liste blanche déclenche le rechargement de nginx et de fail2ban dans l'invité concerné.

Si un bénévole constate qu'une liste blanche n'a pas été répandue, il faut le signaler à l'administrateur.

### Administrateur Odoo (root sur l'hôte Proxmox)

**Voir avant d'agir** :

```bash
sudo pve-config-sync.py --check              # rapport seulement : code de sortie 1 si un invité n'a pas tout
sudo pve-config-sync.py --diff --guests 105  # les différences, valeurs secrètes masquées
```

**Appliquer** :

```bash
sudo pve-config-sync.py                      # ce qui changerait, puis la question
sudo pve-config-sync.py --files nginx-tools-white-list.conf --guests 105,433
```

`--force` remplace le fichier de l'invité par celui de l'hôte, sans fusion. C'est dangereux si l'invité a des réglages propres : à réserver à un fichier que vous maîtrisez entièrement.

**Automatiser** : `sudo pve-config-sync.py --install-timer` lance la synchronisation chaque jour à 4 h 41.

**Retrouver ce qui a été changé** : `sudo pve-config-sync.py --history`.

**Après une modification de liste blanche** : la commande `APPLY_COMMAND` (par défaut `nginx-hardening.sh --update --yes`) est lancée dans l'invité, pour que nginx et fail2ban prennent le changement en compte. `--no-apply` l'évite ; faites alors le rechargement à la main.

**Configuration** : `/etc/default/pve-config-sync.conf`, puis `~/.pve-config-sync.conf`. Clés importantes : `FILES` (ce qui est envoyé), `GUESTS` et `EXCLUDE` (où), `APPLY_COMMAND`.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : pve-config-sync.py [--anonymize] [--apply-command CMD] [--changelog] [--check] [-c FILE]
                          [--config-merge] [--diff] [--exclude IDS] [--files LIST] [--force]
                          [--guests IDS] [-h] [--history [DAYS]] [--install-timer] [--lang LANG]
                          [--mark] [--menu] [--no-apply] [--report-err] [--source FOLDER]
                          [--theme N] [--uninstall-timer] [-v] [--version] [--yes]

Installe les fichiers de configuration communs de /etc/default de l'hôte Proxmox dans chaque
conteneur LXC et VM où ils manquent, et les fusionne là où ils existent (les entrées de l'hôte
sont ajoutées, les valeurs de l'invité sont gardées).

options :
  --anonymize          Anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons)
                       par des pseudonymes stables ; clé ANONYMIZE
  --apply-command CMD  Commande lancée dans un invité dont les listes de nginx-tools ont changé
                       (liste blanche, lieux, robots, CMS) quand son programme y est ; vide :
                       aucune (default: /opt/rlq-admin-tools/nginx-hardening.sh --update --yes);
                       key APPLY_COMMAND
  --changelog          Afficher le journal des modifications
  --check              Rapport seulement, rien n'est écrit ; code de sortie 1 quand un invité n'a
                       pas un fichier ou des entrées de l'hôte (pour pve-watch.py)
  -c, --config FILE    Configuration file to read ALONE (otherwise: /etc/default/pve-config-
                       sync.conf, then the personal file .pve-config-sync.conf; keys
                       APPLY_COMMAND, EXCLUDE, FILES, GUESTS, LANGUAGE, SOURCE, VERBOSE)
  --config-merge       Réécrire le fichier de configuration d'après la NOUVELLE configuration par
                       défaut (exemple de la langue actuelle), en gardant les valeurs du fichier
                       lu jusqu'ici ; l'ancien fichier est d'abord copié en FICHIER.bak-AAAAMMJJ-
                       HHMMSS (avec -c : ce fichier seulement). Puis quitter
  --diff               Afficher les différences entre chaque fichier d'un invité et celui de
                       l'hôte (mots de passe, jetons et clés masqués)
  --exclude IDS        Invités jamais touchés, par numéro : 120,430 ; clé EXCLUDE
  --files LIST         Noms des fichiers de /etc/default à envoyer (défaut : app-default.conf
                       nginx-tools-white-list.conf nginx-tools-ip-location.conf nginx-tools-
                       mail.conf nginx-tools-bot-exempt.conf nginx-tools-cms.conf app-health-
                       check.conf); key FILES
  --force              Remplacer un fichier différent par celui de l'hôte (l'ancien gardé en
                       FICHIER.bak-DATE) au lieu de le fusionner
  --guests IDS         Les conteneurs et VM, par numéro (101,105,433) ou « all » (défaut : tous
                       les invités en marche) ; clé GUESTS
  -h, --help           affiche cette aide et quitte
  --history [DAYS]     Afficher les changements faits dans les invités pendant les DAYS derniers
                       jours (défaut : 30), puis quitter
  --install-timer      Installer une minuterie systemd qui fusionne chaque jour à 4 h 41 (--yes),
                       puis quitter (root)
  --lang LANG          Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --mark               Avec --check : laisser le résultat dans chaque invité, pour l'indicateur
                       MAJ-CFG d'app-log-live.py (toujours fait quand des fichiers sont envoyés)
  --menu               menu interactif des opérations courantes (dialog si installé ; terminal
                       requis)
  --no-apply           Ne pas lancer APPLY_COMMAND dans les invités dont les listes ont changé
  --report-err         Afficher à la fin un rapport d'erreurs à copier-coller (programme, version,
                       serveur, échecs, avertissements)
  --source FOLDER      Dossier des fichiers à envoyer (défaut : /etc/default) ; clé SOURCE
  --theme N            Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond sombre
                       ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond clair,
                       contraste élevé (THEME dans le fichier de configuration ou dans app-
                       default.conf)
  --uninstall-timer    Retirer la minuterie de --install-timer, puis quitter
  -v, --verbose        Afficher chaque commande lancée
  --version            affiche la version et quitte
  --yes                Écrire sans question (tâches planifiées)
```
<!-- AIDE:FIN -->
