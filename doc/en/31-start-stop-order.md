# Start and stop order of the services

This document describes the order in which the server starts and stops the services of an Odoo server: Odoo (erplibre.service), PostgreSQL, nginx, the app-log-live journal, the cache warm-up and the wait for a quiet site before shutdown. It describes the state reached after PR 582 (odoo-update-module.sh 2.12, nginx order) and PR 583 (app-log-live.py 1.250, app-log-live order).

## Diagram

Start (left to right): an arrow means "starts after".

```mermaid
flowchart LR
  A[app-log-live] --> N[nginx]
  N --> O[erplibre - Odoo]
  P[PostgreSQL] --> O
  O --> W[odoo-warmup, 120 s after Odoo]
  O --> L[odoo-wait-low-activity]
```

Stop (left to right): an arrow means "stops before".

```mermaid
flowchart LR
  L2[odoo-wait-low-activity, wait for a quiet site] --> W2[odoo-warmup]
  L2 --> O2[erplibre - Odoo]
  W2 --> O2
  O2 --> N2[nginx]
  O2 --> P2[PostgreSQL]
  N2 --> A2[app-log-live]
  P2 --> A2
```

## Start

1. **app-log-live.service** starts first, before nginx (`Before=nginx.service`, PR 583).
2. **PostgreSQL** (`postgresql.service`) starts at the same time: there is no link with app-log-live.
3. **nginx.service** starts after app-log-live.
4. **erplibre.service** (Odoo) starts after nginx (drop-in `erplibre.service.d/odoo-wait-low-activity.conf`, PR 582) and after PostgreSQL (`Requires=` in its unit).
5. **odoo-warmup-erplibre.service** waits `WARMUP_DELAY` seconds (120 s by default) after Odoo has started, then warms the cache. The warm-up never delays Odoo.
6. **odoo-wait-low-activity.service** starts after Odoo, PostgreSQL and nginx. At start it does nothing (`ExecStart=/bin/true`, `RemainAfterExit=yes`).

## Stop

Stop follows the reverse of the links above.

1. **odoo-wait-low-activity.service** stops first. Its `ExecStop` waits for a quiet site (`SHUTDOWN_WAIT_SEC`, 180 s by default). Odoo, PostgreSQL and nginx keep running during this wait.
2. **odoo-warmup-erplibre.service** stops with Odoo (`Requires=`).
3. **erplibre.service** (Odoo) stops after the wait, and before nginx and PostgreSQL.
4. **nginx.service** and **PostgreSQL** stop after Odoo. The site therefore answers as long as Odoo runs.
5. **app-log-live.service** stops last, after nginx.

## What remains to do on each server

- After PR 583 is merged, run `app-log-live.py --install-service` once as root. The unit is rewritten only if its text has changed.
- After PR 582 is merged, run `odoo-update-module.sh --install-service` once as root, to write the nginx drop-in (`--install-service` is an accepted alias).
- For the warm-up, `odoo-warmup.py --install-service` installs the unit under the right name (`odoo-warmup-erplibre.service`). An old unit named after another service (for example `odoo-warmup-app-log-live.service`) is not removed by that option: disable it with `systemctl disable --now`, delete its file in `/etc/systemd/system`, then run `systemctl daemon-reload`.

## Check the order

```
systemctl show -p Before -p After app-log-live.service
systemctl show -p Before -p After nginx.service
systemctl show -p Before -p After erplibre.service
```

After a server reboot, the real order appears in the journal:

```
journalctl -b -1 -o short-precise -u app-log-live.service -u nginx.service -u erplibre.service -u postgresql.service -u odoo-wait-low-activity.service -u odoo-warmup-erplibre.service
```

The shutdown is read in the same command (`-b -1`: the previous boot).

## Points of attention

- `Before=` and `After=` start nothing: they only set the order. A missing service does not block the others, unless it is listed in `Requires=`.
- If the site stops answering after a shutdown, check that nginx stops after erplibre: `systemctl show -p After erplibre.service` must contain `nginx.service`.
- A `SHUTDOWN_WAIT_SEC` value above 1500 seconds triggers a warning: the hypervisor may stop the container before the wait ends (see the Proxmox shutdown timeout).
