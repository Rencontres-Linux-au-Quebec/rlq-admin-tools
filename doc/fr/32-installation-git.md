# Installation et mise à jour avec Git

Les programmes sont publiés sur GitHub, dans le dépôt `rlq-admin-tools`. On les installe en copiant ce dépôt avec **Git** dans `/opt/rlq-admin-tools`, et on les met à jour avec une seule commande. Il n'y a plus d'archive `.zip` à télécharger, à décompresser et à recopier.

## Avant de commencer

- Git doit être installé : `sudo apt-get install -y git`.
- Ne modifiez jamais les fichiers dans `/opt/rlq-admin-tools` à la main : la mise à jour les remettrait à la version publiée.
- Votre configuration n'est pas dans ce dossier. Elle reste dans `/etc/default/` et dans `~/.NOM.conf`, et la mise à jour ne la touche pas.

## Premiers pas dans Git

Si Git vous est nouveau, le livre gratuit *Pro Git*, en français, explique les notions de base en quelques pages : [git-scm.com/book/fr/v2](https://git-scm.com/book/fr/v2) (chapitre « Démarrage rapide »).

Pour cette page, trois mots suffisent :

- **cloner** (`git clone`) : copier un dépôt distant sur votre serveur ;
- **récupérer** (`git fetch`, puis `git reset --hard origin/main`) : faire correspondre la copie locale à la version publiée sur GitHub ;
- **état** (`git status`) : voir si des fichiers de la copie locale ont été modifiés.

## Première installation (root)

```bash
sudo git clone https://github.com/Rencontres-Linux-au-Quebec/rlq-admin-tools.git /opt/rlq-admin-tools
sudo /opt/rlq-admin-tools/rlq.sh --install
```

La seconde commande ajoute `/opt/rlq-admin-tools` au PATH de tous les utilisateurs et crée les alias `rlq_fetch`, `rlq_status` et `rlq_version`. Pour les voir, ouvrez une nouvelle session, ou tapez `source /etc/profile.d/rlq-admin-tools.sh`. Avec zsh, qui ne lit pas `/etc/profile.d`, elle ajoute aussi un bloc à `/etc/zsh/zshrc` (`rlq.sh` 1.31). Si zsh est installé plus tard, relancez-la.

Les aliases installés avant cette version appellent encore `rlq.sh fetch` (sans `--`), ce qui fonctionne avec un avertissement. Relancez `sudo /opt/rlq-admin-tools/rlq.sh --install` une fois pour les réécrire avec les options (`--fetch`, `--status`, `--version`).

Sur un hôte Proxmox, `host-perf-audit.py --repo-init` fait ces étapes, et `--guests` les fait aussi dans les conteneurs ou les machines virtuelles.

## Mettre à jour

```bash
sudo /opt/rlq-admin-tools/rlq.sh --fetch
```

Cette commande amène la copie sur la version la plus récente de `origin/main`. Si des fichiers ont été modifiés dans `/opt/rlq-admin-tools`, la mise à jour s'arrête et les liste : elle ne les écrase pas. L'option `--force` les perdrait ; ne l'utilisez qu'en sachant ce qui sera perdu.

Dans une session root, l'alias `rlq_fetch` fait la même chose. Avec `sudo`, utilisez le chemin complet : `sudo` ne garde pas les alias.

## Vérifier la version et l'état

```bash
/opt/rlq-admin-tools/rlq.sh --version     # commit installé
/opt/rlq-admin-tools/rlq.sh --status      # branche, dernier commit, modifications locales
/opt/rlq-admin-tools/rlq.sh --list        # programmes du dépôt et leurs versions
```

## Fusionner la configuration de tous les programmes

Après une mise à jour, les modèles de configuration peuvent avoir changé. `rlq.sh --config-merge` lance `--config-merge` sur chaque programme du dépôt qui le gère (Python et Bash). Un programme qui ne peut pas tourner sur ce serveur (voir `rlq.sh --applicable`) et qui n'a pas encore de configuration est laissé de côté : aucun fichier n'est créé pour lui. Un fichier existant est toujours mis à jour :

```bash
sudo /opt/rlq-admin-tools/rlq.sh --config-merge
```

Chaque programme garde une copie avant d'écrire : `/etc/default/old-cfg/FICHIER.bak-AAAAMMJJ-HHMMSS` pour un fichier de `/etc/default`, à côté du fichier ailleurs (`~/.PROGRAMME.conf`, `-c FICHIER`). Les anciennes copies laissées directement dans `/etc/default` par les versions précédentes sont déplacées dans `old-cfg` en même temps ; `rlq.sh --move-old-config` ne fait que cela. Rien n'est jamais effacé. Une configuration déjà à jour n'est ni réécrite ni copiée. Un programme qui refuse la fusion (valeur fausse, par exemple) n'écrit rien et ses problèmes sont affichés. Le code de sortie vaut 0 seulement si tous les programmes ont fusionné.

## Changer l'adresse du dépôt

Si `git -C /opt/rlq-admin-tools remote -v` montre une autre adresse que celle de GitHub, corrigez-la, puis mettez à jour :

```bash
sudo git -C /opt/rlq-admin-tools remote set-url origin https://github.com/Rencontres-Linux-au-Quebec/rlq-admin-tools.git
sudo /opt/rlq-admin-tools/rlq.sh --fetch
```

## Tests

```bash
/opt/rlq-admin-tools/nginx-tools-tests/run-all.sh
```

Les programmes et les tests viennent du même dépôt : ils sont toujours à la même version.

## En cas de problème

- **`git: command not found`** : installez Git (`sudo apt-get install -y git`).
- **`exists and is not a git clone`** : le dossier `/opt/rlq-admin-tools` existe déjà sans être un dépôt Git. Renommez-le (`sudo mv /opt/rlq-admin-tools /opt/rlq-admin-tools.old`), puis refaites la première installation.
- **`REFUSED: local changes`** : des fichiers du dépôt ont été modifiés. Sauvegardez-les ailleurs, ou annulez les modifications avec Git, puis relancez `fetch`.
