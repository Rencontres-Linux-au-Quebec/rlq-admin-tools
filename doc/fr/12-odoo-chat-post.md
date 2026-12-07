# odoo-chat-post.py - canaux d'alerte Discuss et robot restreint

Crée dans Discuss, par l'API externe d'Odoo, les **canaux et fils d'alertes** de l'équipe (sécurité, courriels, sauvegardes, mises à jour, jour d'événement), chacun avec un premier message qui explique son rôle. Il publie ensuite les alertes dans ces canaux. Il n'a **aucun accès à PostgreSQL** : tout passe par l'API d'Odoo avec une clé d'API.

> **Droits** : **entièrement utilisable sans root**. Seule la lecture de `/etc/default/odoo-chat-post.conf` (clé d'API, droits 600) pourrait demander root ; sinon le fichier personnel `~/.odoo-chat-post.conf` suffit.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Accès des canaux](#accès-des-canaux)
- [Le compte robot](#le-compte-robot)
- [Options avancées](#options-avancées)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
odoo-chat-post.py --list                                          # le catalogue : présent ou absent dans Odoo
odoo-chat-post.py --create --dry-run --suggested                  # aperçu de ce qui serait créé
odoo-chat-post.py --post "Odoo-Erreurs/HTTP 5xx" --message "Rafale de 5xx à 14 h 02"
echo "texte" | odoo-chat-post.py --post "Odoo-Erreurs/HTTP 5xx" --message -
```

- `--create` ne crée que ce qui manque. Il ne modifie jamais un canal existant.
- `--event JPOL26` crée les fils d'un événement (`JPOL26-Inscriptions`, `JPOL26-Sondages`).

## Accès des canaux

Par défaut, les canaux sont visibles de tous les utilisateurs internes. `--members vous@example.org,tux-bot` les restreint aux comptes listés et crée un groupe restreint « Alertes équipe (odoo-chat-post) ».

## Le compte robot

`--create-bot` crée un utilisateur interne **sans autre droit que d'écrire dans ces canaux**. Au premier lancement, il crée aussi sa clé d'API (un an si Odoo le permet, sinon 7 jours) et écrit `LOGIN` et `API_KEY` dans la configuration (droits 600, version précédente sauvegardée).

Odoo ne permet pas de créer une clé d'API par l'API externe : le programme ouvre donc une session web et rejoue l'assistant « Clé d'API ». Si votre version d'Odoo diffère, créez la clé à la main dans *Préférences > Sécurité du compte* et placez-la dans le fichier.

## Options avancées

```bash
odoo-chat-post.py --create-bot                 # crée le compte robot et sa clé d'API
odoo-chat-post.py --renew-key                  # émet une nouvelle clé (l'ancienne reste valide jusqu'à son échéance)
odoo-chat-post.py --create --members vous@example.org,tux-bot
```

Pour écrire dans `/etc/default` plutôt que dans le dossier personnel, lancer le programme en root.

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : les alertes de l'équipe arrivent dans Discuss, la messagerie interne d'Odoo, dans des canaux thématiques (sécurité, courriels, sauvegardes, mises à jour, jour d'événement). Vous n'avez rien à installer : vous lisez les canaux dans Odoo.

**Ce que vous pouvez faire depuis le terminal** :

```bash
odoo-chat-post.py --list                      # les canaux présents ou manquants dans Odoo
odoo-chat-post.py --post "Odoo-Erreurs/HTTP 5xx" --message "Rafale de 5xx à 14 h 02"
```

Le programme ne crée que ce qui manque, et ne modifie jamais un canal existant.

**Bon réflexe** : si une alerte mérite une suite, la noter dans le canal concerné, pour que les autres bénévoles sachent qu'elle est prise en charge.

### Administrateur Odoo (root)

**Créer le compte robot** : un utilisateur interne qui n'a d'autre droit que d'écrire dans ces canaux, sans accès à la base de données :

```bash
odoo-chat-post.py --create-bot
```

Au premier lancement, le programme crée aussi la clé d'API et l'écrit dans la configuration (droits 600, version précédente sauvegardée). Odoo ne permet pas de créer une clé par l'API externe : le programme rejoue donc l'assistant « Clé d'API » dans une session web. Si votre version diffère, créez la clé à la main dans *Préférences > Sécurité du compte*, puis placez-la dans le fichier.

**Créer les canaux** :

```bash
odoo-chat-post.py --create --dry-run --suggested     # aperçu
odoo-chat-post.py --create --suggested               # création
```

**Restreindre l'accès** : par défaut, les canaux sont visibles de tous les utilisateurs internes. Pour limiter aux comptes listés :

```bash
odoo-chat-post.py --create --members vous@example.org,tux-bot
```

Cela crée un groupe restreint « Alertes équipe (odoo-chat-post) ».

**Renouveler la clé** : `odoo-chat-post.py --renew-key`. L'ancienne clé reste valide jusqu'à son échéance, ce qui laisse le temps de mettre à jour la configuration.

**Fils d'un événement** : `--event JPOL26` crée les fils `JPOL26-Inscriptions` et `JPOL26-Sondages`.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : odoo-chat-post.py [--anonymize] [--api-url URL] [--bot-config FILE] [--bot-login LOGIN]
                         [--catalog FILE] [--changelog] [-c FILE] [--config-merge] [--create]
                         [--create-bot] [--db NAME] [--dry-run] [--event NAME] [--group XMLID]
                         [-h] [--lang LANG] [--list] [--login USER] [--members LOGINS] [--menu]
                         [--message TEXT] [--no-members] [--post CHANNEL/THREAD] [--renew-key]
                         [--report-err] [--suggested] [--theme N] [-v] [--version]

Crée dans Odoo (Discuss) les canaux et fils d'alertes de l'équipe, avec un premier message qui dit
la raison de chacun, et y publie des alertes.

options :
  --anonymize           Anonymise ce qui est affiché (adresses IP, courriels, identifiants,
                        jetons) par des pseudonymes stables ; clé ANONYMIZE
  --api-url URL         Adresse d'Odoo (ex. https://erp.exemple.org) ; clé URL du fichier de
                        configuration
  --bot-config FILE     Avec --create-bot : fichier qui reçoit LOGIN et API_KEY du robot (droits
                        600, ancienne version sauvegardée) ; répétable ; défaut :
                        /etc/default/odoo-chat-post.conf
  --bot-login LOGIN     Avec --create-bot : identifiant du compte du robot (défaut : tux-bot)
  --catalog FILE        Catalogue des canaux et fils (JSON) (défaut : doc/odoo-chat-
                        post.catalogue.json)
  --changelog           Affiche le journal des modifications
  -c, --config FILE     Fichier de configuration à lire SEUL (sinon : /etc/default/odoo-chat-
                        post.conf, puis le fichier personnel .odoo-chat-post.conf ; options en
                        MAJUSCULES : API_KEY, DB, EVENTS, GROUP, LANGUAGE, LOGIN, MEMBERS,
                        NO_MEMBERS, SUGGESTED, URL)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --create              Crée les canaux et fils qui manquent, avec leur premier message (ne
                        modifie jamais un canal existant)
  --create-bot          Crée le compte du robot (--bot-login) : utilisateur interne SANS autre
                        droit ; à la première exécution crée aussi sa clé API (un an si Odoo le
                        permet) et l'écrit dans --bot-config ; un compte existant n'est pas
                        modifié
  --db NAME             Base de données d'Odoo
  --dry-run             Avec --create : montre ce qui serait créé, sans rien écrire
  --event NAME          Événement dont les fils sont créés (ex. JPOL26 : JPOL26-Inscriptions,
                        JPOL26-Sondages) ; répétable ; clé EVENTS ; défaut : JPOL26
  --group XMLID         Groupe qui voit les canaux et en devient membre (défaut : base.group_user,
                        les utilisateurs internes)
  -h, --help            affiche cette aide et quitte
  --lang LANG           Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --list                Liste les canaux et fils du catalogue (présent ou absent), puis quitte
  --login USER          Compte Odoo propriétaire de la clé API
  --members LOGINS      Accès RESTREINT : comptes Odoo (identifiants séparés par des virgules) qui
                        voient les canaux et en sont membres, eux seuls (ex.
                        admin@example.org,tux-bot) ; clé MEMBERS
  --menu                menu interactif des opérations courantes (dialog si installé ; terminal
                        requis)
  --message TEXT        Avec --post : le texte à publier (« - » : lire l'entrée standard)
  --no-members          Ne pas ajouter les comptes du groupe comme membres des nouveaux canaux
  --post CHANNEL/THREAD
                        Publie --message dans ce canal ou fil (ex. « Odoo-Erreurs/HTTP 5xx »)
  --renew-key           Avec --create-bot : crée une NOUVELLE clé API pour un robot déjà présent
                        (l'ancienne reste valable jusqu'à son expiration)
  --report-err          Afficher à la fin un rapport d'erreurs à copier-coller (programme,
                        version, serveur, échecs, avertissements)
  --suggested           Inclut aussi les canaux suggérés du catalogue (sécurité, courriels,
                        sauvegardes, mises à jour, jour J)
  --theme N             Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond
                        sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond
                        clair, contraste élevé (THEME dans le fichier de configuration ou dans
                        app-default.conf)
  -v, --verbose         Affiche chaque commande externe lancée et chaque requête web (sur la
                        sortie d'erreur)
  --version             affiche la version et quitte
```
<!-- AIDE:FIN -->
