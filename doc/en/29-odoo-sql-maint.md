# odoo-sql-maint.sh - maintenance queries for the Odoo database

A menu of **maintenance SQL queries** for an Odoo database: check the connection, the state of the push and VAPID keys, find orphan tables, the scheduled backups made inside Odoo, and the traces of an XSS. Some queries **change** the database: they are marked `[destructive]`.

- **Simulation**: with `--dry-run`, a query that writes is rolled back at the end.
- **Audit log**: each run is recorded in `LOG_FILE`.
- **Protection**: a database that matches `PROD_PATTERN` requires `--yes` for a destructive query.
- **Exports before deletion**: `--export-drop-table` exports an orphan table into `EXPORT_DIR`, then drops it.
- **Language**: French or English (`UI_LANG`, `--language`).

> **Rights**: the program connects to PostgreSQL with the `PG_*` parameters. It needs an account that can read and change the target database; on a production server, every destructive action also needs confirmation.

## Contents

- [Getting started](#getting-started)
- [Available queries](#available-queries)
- [Running without the menu](#running-without-the-menu)
- [Configuration](#configuration)
- [All options](#all-options)

## Getting started

```bash
odoo-sql-maint.sh --list                          # available queries
odoo-sql-maint.sh --database my_db                # opens the menu on this database
odoo-sql-maint.sh --run connection-test           # one query without the menu (read only)
```

The first run creates the personal configuration file (`~/.odoo-sql-maint.conf`), where every key is a comment (default values): remove the `#` to change a value.

## Available queries

| Query | What it does |
|---|---|
| `connection-test` | tests the connection and shows the server version |
| `vapid-status` | state of the VAPID keys (length and first six characters only) |
| `push-count` | counts the push subscriptions |
| `push-purge` | deletes all push subscriptions (production copies) `[destructive]` |
| `vapid-neutralize` | deletes the VAPID keys (Odoo regenerates them when needed) `[destructive]` |
| `orphan-tables` | tables that no Odoo model uses, the largest first |
| `backup-crons` | scheduled backups made inside Odoo (modules `auto_backup`, `auto_database_backup`) |
| `backup-crons-disable` | disables the backups made inside Odoo, reversible `[destructive]` |
| `backup-crons-enable` | enables them again `[destructive]` |
| `xss-content` | searches for XSS patterns (`<script`, `onerror=`, `javascript:`) in messages, the chatter, Live Chat and HTML fields |
| `xss-persistence` | searches for traces of an XSS: administrators, server actions, scheduled tasks, API keys, views, parameters (last 90 days) |

To remove an orphan table you no longer need: `--export-drop-table NAME` exports it first into `EXPORT_DIR`. Try with `--dry-run` first.

## Running without the menu

```bash
odoo-sql-maint.sh --run connection-test,vapid-status            # several queries, in order
odoo-sql-maint.sh --run backup-crons-disable --dry-run          # simulation: everything is rolled back
odoo-sql-maint.sh --run push-purge --yes                        # destructive: confirmation given in advance
odoo-sql-maint.sh --run xss-persistence --since "2026-11-26" --until "2026-11-29"
```

With `--since` (and `--until`), `xss-persistence` shows **every** row created or modified in the period, without the limit of 200 rows. For each view, it gives the module it comes from and the excerpt of the script it holds (`VIEW_SCRIPT`). The views with a script that come from no module are listed whatever their date.

## Configuration

Files read, in this order (the last one wins): `/etc/default/odoo-sql-maint.conf`, then `~/.odoo-sql-maint.conf`. The command line wins over both. The language is also read in `app-default.conf`: see [Reading order](00-overview.md#reading-order-of-the-configuration).

Main keys:

- `PG_HOST`, `PG_PORT`, `PG_USER`, `PG_DATABASE`: connection and target database.
- `LOG_FILE`: audit log of the runs.
- `PROD_PATTERN`: pattern of the production databases; a destructive query there requires `--yes`.
- `UI_LANG`: `fr` or `en`.
- `EXPORT_DIR`: folder of the exports made by `--export-drop-table`.

## All options

Run `odoo-sql-maint.sh --help` for the full list of options, sorted alphabetically.

## Queries in a file (1.20)

Queries can also be defined in a file: `/etc/default/odoo-sql-maint.queries`, then `~/.odoo-sql-maint.queries` (the last block of a name wins). Template: `doc/en/odoo-sql-maint.queries.example`, with the queries `participants-2026` and `sondages-2026`. Run `odoo-sql-maint.sh --menu` to choose them in the menu. Every query of these files is read only: `odoo-sql-maint.sh --check-queries` checks the file without database access and gives the reason of each refusal.
