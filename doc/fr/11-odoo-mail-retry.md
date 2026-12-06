# odoo-mail-retry.py - lister et renvoyer les courriels en échec

Lit la base d'Odoo et liste les courriels à l'état **exception** (échec d'envoi) : sujet, date, destinataires (masqués, sauf avec `--details`) et une cause classée *transitoire* ou *PERMANENTE*. Un menu propose ensuite de renvoyer tous les courriels, un lot des plus anciens, ou une sélection.

> **Droits** : **refusé sans root**, car tout passe par PostgreSQL. Sans root, seul un accès accordé dans `sudoers` à `sudo -n -u postgres` permet de le lancer. Aucun rôle de bénévole ne couvre ce programme : root (rôle `rlq-admin-all`).

## Sommaire

- [Ce que fait le programme](#ce-que-fait-le-programme)
- [Options avancées (root)](#options-avancées-root)
- [Adresses invalides des inscriptions](#adresses-invalides-des-inscriptions)
- [Toutes les options](#toutes-les-options)

## Ce que fait le programme

- Lister les courriels en échec, avec leur cause probable. Une cause *transitoire* (serveur de courriel momentanément indisponible) se règle souvent en renvoyant. Une cause *PERMANENTE* (adresse invalide, expéditeur refusé) ne se règle pas en renvoyant.
- Renvoyer : le courriel repasse à l'état *sortant* (comme le bouton « Réessayer » d'Odoo), et l'action planifiée d'Odoo l'envoie.

Le programme est le **seul de la suite qui écrit dans la base d'Odoo**. Chaque action est consignée dans `/var/lib/nginx-tools/mail-retry.log`. Il ne renvoie jamais sans terminal, sauf avec `--resend --yes`.

## Options avancées (root)

```bash
sudo odoo-mail-retry.py --db mabase --days 30            # lister les échecs des 30 derniers jours
sudo odoo-mail-retry.py --resend --yes --batch 10        # sans question : les 10 plus anciens
sudo odoo-mail-retry.py --sent 20                        # les 20 derniers courriels envoyés
```

Note pour les administrateurs : `mail.mail` hérite de `mail.message`, donc le **sujet** est dans `mail_message.subject`. Une écriture directe en SQL ne vide pas le cache des paramètres d'Odoo : ne jamais s'en servir pour changer un réglage.

## Adresses invalides des inscriptions

Avant les courriels en échec, le programme liste les inscriptions aux événements dont l'adresse est invalide, avec la correction suggérée (par exemple `marie@hotmail'com` devient `marie@hotmail.com`). Le menu les corrige toutes (`a`) ou une à une (`c`). `--invalid-emails` ne montre que celles-ci ; `--fix --yes` applique les suggestions sans question.

Une correction modifie, en une seule transaction, l'inscription, son contact (seulement s'il avait la même adresse erronée) et les courriels en échec de cette inscription, qui repassent « En attente ». L'identifiant d'un compte Odoo n'est jamais modifié.

## Toutes les options

{{HELP}}
