# odoo-chat-post.py - canaux d'alerte Discuss et robot restreint

Crée dans Discuss, par l'API externe d'Odoo, les **canaux et fils d'alertes** de l'équipe (sécurité, courriels, sauvegardes, mises à jour, jour d'événement), chacun avec un premier message qui explique son rôle. Il publie ensuite les alertes dans ces canaux. Il n'a **aucun accès à PostgreSQL** : tout passe par l'API d'Odoo avec une clé d'API.

> **Droits** : **entièrement utilisable sans root**. Seule la lecture de `/etc/default/odoo-chat-post.conf` (clé d'API, droits 600) pourrait demander root ; sinon le fichier personnel `~/.odoo-chat-post.conf` suffit.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Accès des canaux](#accès-des-canaux)
- [Le compte robot](#le-compte-robot)
- [Options avancées](#options-avancées)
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

## Toutes les options

{{HELP}}
