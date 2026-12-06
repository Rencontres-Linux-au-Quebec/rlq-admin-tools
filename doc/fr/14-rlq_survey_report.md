# rlq_survey_report - module Odoo 18 des sondages et rapports

Module Odoo 18 Community (dépend de `survey`, `mail` et `event`) pour les sondages mensuels des Rencontres Linux au Québec. Cette page a deux publics : les **utilisateurs Odoo** (sections « Pour commencer ») et l'**administrateur** (section « Administration »).

> **Droits** : un utilisateur Odoo agit selon ses groupes dans Odoo, pas selon le système. Installer ou mettre à jour le module demande root (via `odoo-update-module.sh`, rôle `rlq-admin-all`). Le guide utilisateur complet est servi dans Odoo à `/rlq_survey_report/aide`.

## Sommaire

- [Pour commencer (utilisateurs Odoo)](#pour-commencer-utilisateurs-odoo)
- [Ce que fait le module](#ce-que-fait-le-module)
- [Administration (root ou rôle sudo)](#administration-root-ou-rôle-sudo)
- [Paramètres système](#paramètres-système)
- [Tâches planifiées](#tâches-planifiées)
- [Mise à jour du module](#mise-à-jour-du-module)
- [Guide par profil](#guide-par-profil)

## Pour commencer (utilisateurs Odoo)

- **Rapports** : synthèse de toutes les rencontres, détail par rencontre, fiche par participant, section « À surveiller ». Les exports HTML, PDF et Excel sont protégés par mot de passe.
- **Courriels invalides** : menu *Événements > Courriels invalides*. Chaque inscription dont l'adresse ne peut pas recevoir de courriel est listée, avec la correction suggérée. Le bouton **Corriger et renvoyer** corrige l'inscription et renvoie la confirmation.
- **Groupes et étiquettes** : chaque type de billet crée un groupe `RLQ-<PRÉFIXE>-<billet>`, reflété en étiquette de contact. L'assistant « Vérifier les groupes et étiquettes » montre un aperçu avant d'appliquer.

## Ce que fait le module

- **Sondage par type de billet** : chaque type de billet peut pointer vers un sondage différent.
- **Réponses envoyées au participant** à la fin d'un sondage (activé sondage par sondage).
- **Avertissements d'inscriptions** : un courriel quand un événement atteint N inscriptions, répété tous les N (`rlq_alerte_repeter`), et à chaque sondage complété.
- **Actions de suivi** et commentaires internes par sondage.
- **Adresses invalides** : une faute de ponctuation qui ne change aucune lettre est corrigée dès l'inscription, avant le courriel de confirmation.

## Administration (root ou rôle sudo)

```bash
sudo odoo-update-module.sh --backup --zip rlq_survey_report.18.0.1.N.0.zip
```

Essayer d'abord sur une **base de développement** : le module a été écrit sans instance Odoo sous la main. Le fichier `doc/NOTES_VALIDATION.md` de son dépôt liste, version par version, ce qu'il faut confirmer. Des tests Odoo existent dans `tests/` :

```bash
odoo-bin -d BASE_DE_TEST -i rlq_survey_report --test-enable --test-tags rlq_survey_report --stop-after-init
```

Le `run-all.sh` du module enchaîne ruff, la vérification de syntaxe, les tests autonomes (sans Odoo) et, si PostgreSQL et Odoo existent, une base jetable avec les tests Odoo.

## Paramètres système

Réglés par un administrateur Odoo (*Paramètres > Technique > Paramètres système*).

| Clé | Rôle |
|---|---|
| `rlq_survey_report.mot_de_passe_defaut` | mot de passe proposé dans le formulaire d'export : **à définir après l'installation** |
| `rlq_survey_report.courriel_inscriptions` | adresse des avertissements d'inscriptions, quand l'événement n'en a pas |
| `rlq_survey_report.url_aide` | cible du bouton « Aide » |
| `rlq_survey_report.synchro_minutes_defaut` | intervalle proposé pour une synchronisation périodique (minimum 5, défaut 15) |
| `rlq_survey_report.etiquettes_groupes` | `1` (défaut) : étiquettes de contact pour les groupes ; `0` désactive |
| `rlq_survey_report.registration_email_autofix` | `syntax` (défaut), `off`, ou `typos` (corrige aussi un domaine courant mal écrit) |

## Tâches planifiées

- Purge quotidienne des copies non anonymisées de plus de 3 jours.
- Synchronisation quotidienne des étiquettes.
- Synchronisation périodique des sondages et événements cochés : tâche désactivée tant qu'aucune case n'est cochée. Les groupes sont de toute façon mis à jour à chaque inscription, sondage terminé ou création de compte.

## Mise à jour du module

Voir [odoo-update-module.sh](09-odoo-update-module.md) pour la procédure contrôlée avec sauvegarde et retour arrière.

## Guide par profil

### Utilisateur normal (utilisateur Odoo)

**À quoi ça sert** : le module gère les sondages après chaque rencontre, les rapports, les avertissements d'inscriptions et les adresses de courriel invalides. Vous l'utilisez dans Odoo, pas dans le terminal.

**Tâches courantes** :

1. **Consulter un rapport** : menu des rapports, synthèse de toutes les rencontres, détail par rencontre ou fiche par participant. La section « À surveiller » liste ce qui demande une attention.
2. **Exporter** : les exports HTML, PDF et Excel sont protégés par mot de passe. Demandez le mot de passe à l'administrateur, il n'est pas écrit dans ce guide.
3. **Corriger une adresse invalide** : menu *Événements > Courriels invalides*. Le bouton **Corriger et renvoyer** corrige l'inscription et renvoie la confirmation.
4. **Groupes et étiquettes** : chaque type de billet crée un groupe `RLQ-<PRÉFIXE>-<billet>`. L'assistant « Vérifier les groupes et étiquettes » montre un aperçu avant d'appliquer quoi que ce soit.
5. **Aide complète** : le guide utilisateur est servi dans Odoo à `/rlq_survey_report/aide`.

### Administrateur Odoo (root ou rôle sudo)

**Paramètres à régler après l'installation** (*Paramètres > Technique > Paramètres système*) :

- `rlq_survey_report.mot_de_passe_defaut` : mot de passe proposé pour les exports. **À définir dès l'installation.**
- `rlq_survey_report.courriel_inscriptions` : adresse des avertissements d'inscriptions, quand l'événement n'en a pas.
- `rlq_survey_report.registration_email_autofix` : `syntax` (défaut), `off`, ou `typos` (corrige aussi un domaine courant mal écrit).

**Tâches planifiées** : purge quotidienne des copies non anonymisées de plus de 3 jours ; synchronisation quotidienne des étiquettes ; synchronisation périodique des sondages et événements cochés (désactivée tant qu'aucune case n'est cochée).

**Mise à jour du module** : toujours avec sauvegarde et retour arrière.

```bash
sudo odoo-update-module.sh --backup --zip rlq_survey_report.18.0.1.N.0.zip
```

**Avant de passer en production** : essayer sur une base de développement. Le fichier `doc/NOTES_VALIDATION.md` du dépôt du module liste, version par version, ce qu'il faut confirmer. Les tests Odoo se lancent ainsi :

```bash
odoo-bin -d BASE_DE_TEST -i rlq_survey_report --test-enable --test-tags rlq_survey_report --stop-after-init
```

**Règle de prudence** : un utilisateur Odoo agit selon ses groupes dans Odoo, pas selon le système. Vérifiez les groupes avant de donner un accès aux rapports.

## Toutes les options

Ce module n'a pas de ligne de commande propre : son comportement se règle dans Odoo (ci-dessus) et ses commandes passent par `odoo-update-module.sh` et `odoo-bin`.
