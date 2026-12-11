# Ordre de démarrage et d'arrêt des services

Ce document décrit dans quel ordre le serveur démarre et arrête les services d'un serveur Odoo : Odoo (erplibre.service), PostgreSQL, nginx, le journal app-log-live, le préchauffage du cache et l'attente d'un site calme avant l'arrêt. Il décrit l'état obtenu après les PR 582 (odoo-update-module.sh 2.12, ordre de nginx) et 583 (app-log-live.py 1.250, ordre de app-log-live).

## Schéma

Démarrage (de gauche à droite) : une flèche signifie « démarre après ».

```mermaid
flowchart LR
  A[app-log-live] --> N[nginx]
  N --> O[erplibre - Odoo]
  P[PostgreSQL] --> O
  O --> W[odoo-warmup, 120 s après Odoo]
  O --> L[odoo-wait-low-activity]
```

Arrêt (de gauche à droite) : une flèche signifie « s'arrête avant ».

```mermaid
flowchart LR
  L2[odoo-wait-low-activity, attente d'un site calme] --> W2[odoo-warmup]
  L2 --> O2[erplibre - Odoo]
  W2 --> O2
  O2 --> N2[nginx]
  O2 --> P2[PostgreSQL]
  N2 --> A2[app-log-live]
  P2 --> A2
```

## Démarrage

1. **app-log-live.service** démarre le premier, avant nginx (`Before=nginx.service`, PR 583).
2. **PostgreSQL** (`postgresql.service`) démarre en même temps : aucun lien avec app-log-live.
3. **nginx.service** démarre après app-log-live.
4. **erplibre.service** (Odoo) démarre après nginx (drop-in `erplibre.service.d/odoo-wait-low-activity.conf`, PR 582) et après PostgreSQL (`Requires=` de son unité).
5. **odoo-warmup-erplibre.service** attend `WARMUP_DELAY` secondes (120 s par défaut) après le démarrage d'Odoo, puis préchauffe le cache. Odoo n'est jamais retardé par le préchauffage.
6. **odoo-wait-low-activity.service** démarre après Odoo, PostgreSQL et nginx. Au démarrage il ne fait rien (`ExecStart=/bin/true`, `RemainAfterExit=yes`).

## Arrêt

L'arrêt suit l'ordre inverse des liens ci-dessus.

1. **odoo-wait-low-activity.service** est arrêté en premier. Son `ExecStop` attend que le site soit calme (`SHUTDOWN_WAIT_SEC`, 180 s par défaut). Odoo, PostgreSQL et nginx tournent encore pendant cette attente.
2. **odoo-warmup-erplibre.service** s'arrête avec Odoo (`Requires=`).
3. **erplibre.service** (Odoo) s'arrête après l'attente, et avant nginx et PostgreSQL.
4. **nginx.service** et **PostgreSQL** s'arrêtent après Odoo. Le site répond donc tant qu'Odoo est en marche.
5. **app-log-live.service** s'arrête en dernier, après nginx.

## Ce qui reste à faire sur chaque serveur

- Après la fusion de la PR 583, lancer une fois `app-log-live.py --install-service` en root. L'unité n'est réécrite que si son texte a changé.
- Après la fusion de la PR 582, lancer une fois `odoo-update-module.sh --install-service` (ou `--install-service` selon la version) en root, pour écrire le drop-in de nginx.
- Pour le préchauffage, `odoo-warmup.py --install-service` installe l'unité avec le bon nom (`odoo-warmup-erplibre.service`). Une ancienne unité nommée d'après un autre service (par exemple `odoo-warmup-app-log-live.service`) ne se retire pas avec cette option : la désactiver avec `systemctl disable --now`, supprimer son fichier dans `/etc/systemd/system`, puis `systemctl daemon-reload`.

## Vérifier l'ordre

```
systemctl show -p Before -p After app-log-live.service
systemctl show -p Before -p After nginx.service
systemctl show -p Before -p After erplibre.service
```

Après un redémarrage du serveur, l'ordre réel apparaît dans le journal :

```
journalctl -b -1 -o short-precise -u app-log-live.service -u nginx.service -u erplibre.service -u postgresql.service -u odoo-wait-low-activity.service -u odoo-warmup-erplibre.service
```

Le contrôle de l'arrêt se lit dans la même commande (`-b -1` : le démarrage précédent).

## Points d'attention

- `Before=` et `After=` ne démarrent rien : ils ne règlent que l'ordre. Un service absent ne bloque pas les autres, sauf s'il est listé dans `Requires=`.
- Si le site ne répond plus après un arrêt, vérifier que nginx s'arrête bien après erplibre : `systemctl show -p After erplibre.service` doit contenir `nginx.service`.
- Un délai `SHUTDOWN_WAIT_SEC` supérieur à 1500 secondes fait l'objet d'un avertissement ; l'hyperviseur peut arrêter le conteneur avant la fin de l'attente (voir le délai d'arrêt de Proxmox).
