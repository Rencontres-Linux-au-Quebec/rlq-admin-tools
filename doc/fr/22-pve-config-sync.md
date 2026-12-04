# pve-config-sync.py - fichiers communs de /etc/default de l'hôte Proxmox vers chaque invité

À lancer **sur l'hôte Proxmox**, en root. Il envoie les fichiers de configuration communs de `/etc/default` de l'hôte à chaque conteneur LXC et VM :

* un fichier **absent** d'un invité y est installé (même contenu, mêmes droits : un fichier en mode 600 reste privé) ;
* un fichier qui **existe** est **fusionné** : les entrées de l'hôte que l'invité n'a pas sont ajoutées à la fin (une ligne `CLÉ=valeur` selon sa clé, une ligne d'une liste comme `nginx-tools-white-list.conf` selon son adresse) ; les valeurs de l'invité sont gardées (nom de la base, réglages locaux) ;
* `--force` remplace plutôt le fichier de l'invité par celui de l'hôte.

Chaque fichier modifié est d'abord copié en `FICHIER.bak-AAAAMMJJ-HHMMSS` dans l'invité, et chaque changement va dans `/var/lib/pve-config-sync/history.tsv` (`--history`). Les conteneurs sont joints par `pct exec`, les VM par l'agent invité QEMU (`qm set ID --agent enabled=1` et le paquet `qemu-guest-agent` dans la VM). Les invités arrêtés, les modèles et les VM Windows sont laissés de côté, avec la raison.

Quand la liste blanche, les lieux, les robots ou la liste des CMS ont changé dans un invité, `APPLY_COMMAND` (par défaut `nginx-hardening.sh --update --yes`) y est lancée pour que nginx et fail2ban les utilisent ; `--no-apply` l'évite.

```bash
pve-config-sync.py                         # ce qui changerait dans chaque invité, puis la question
pve-config-sync.py --check                 # rapport seulement (code de sortie 1 quand un invité n'a pas tout)
pve-config-sync.py --diff --guests 105     # les différences, valeurs secrètes masquées
pve-config-sync.py --force --files nginx-tools-white-list.conf --guests 105,433
pve-config-sync.py --install-timer         # chaque jour à 4 h 41, sans question
```

Configuration : `/etc/default/pve-config-sync.conf` puis `~/.pve-config-sync.conf`. Clés importantes : `FILES` (ce qui est envoyé), `GUESTS` et `EXCLUDE` (où), `APPLY_COMMAND`.

{{HELP}}
