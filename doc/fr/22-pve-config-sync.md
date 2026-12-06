# pve-config-sync.py - fichiers communs de /etc/default vers chaque invité Proxmox

Envoie les fichiers de configuration communs de `/etc/default` de l'**hôte Proxmox** à chaque conteneur LXC et VM qui en a besoin.

> **Droits** : root, sur l'hôte Proxmox (rôle `rlq-admin-all`).

## Sommaire

- [Ce que fait le programme](#ce-que-fait-le-programme)
- [Pour commencer](#pour-commencer)
- [Options avancées (root)](#options-avancées-root)
- [Configuration](#configuration)
- [Toutes les options](#toutes-les-options)

## Ce que fait le programme

- Un fichier **absent** d'un invité y est installé, avec le même contenu et les mêmes droits : un fichier en mode 600 reste privé.
- Un fichier qui **existe** est **fusionné** : les entrées de l'hôte que l'invité n'a pas sont ajoutées à la fin. Une ligne `CLÉ=valeur` est comparée par sa clé ; une ligne d'une liste (par exemple une adresse de confiance) par son adresse. Les valeurs de l'invité sont gardées : nom de la base, réglages locaux.
- `--force` remplace plutôt le fichier de l'invité par celui de l'hôte.

Chaque fichier modifié est d'abord copié dans l'invité en `FICHIER.bak-AAAAMMJJ-HHMMSS`, et chaque changement est noté dans un historique (`--history`). Les conteneurs sont joints par `pct exec`, les VM par l'agent invité QEMU. Les invités arrêtés, les modèles et les VM Windows sont laissés de côté, avec la raison.

Quand la liste blanche, les lieux, les robots ou la liste des CMS ont changé dans un invité, la commande `APPLY_COMMAND` (par défaut `nginx-hardening.sh --update --yes`) y est lancée pour que nginx et fail2ban les prennent en compte. `--no-apply` l'évite.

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

## Toutes les options

{{HELP}}
