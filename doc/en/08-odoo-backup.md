# odoo-backup.sh - backup and restore in Odoo's native format

Backs up every configured (or detected) database in the format of Odoo's own *Manage Databases* page: `pg_dump --no-owner` text dump + `manifest.json` + `filestore/`, packed as `.zip` (importable by the Odoo page) or `.tar.xz`.

```bash
odoo-backup.sh --dry-run                   # what would be done
odoo-backup.sh                             # back up all databases
odoo-backup.sh --db mydb --dest /mnt/backup
odoo-backup.sh --status                    # backups present, age of the latest, timer, remote copy
odoo-backup.sh --test-restore              # restore the latest backup into a temporary database, check it, delete it
odoo-backup.sh --restore /var/backups/odoo/mydb_2026-10-14.zip --db mydb_copy
odoo-backup.sh --install-timer --times "09:00 16:00 23:00"
```

## Behavior and guarantees

* **Restore never overwrites**: an existing database or filestore is a refusal. Restore into a new name, then switch.
* **Retention**: `KEEP_RECENT_DAYS` keeps *all* backups of the last N days (otherwise several backups per day would be erased), then `KEEP_DAILY`, `KEEP_WEEKLY`, `KEEP_MONTHLY` keep the last of each day, ISO week and month.
* **Remote copy**: `REMOTE=user@host:/path` copies with `rsync`; `--status` tells whether a copy exists off the server (a backup that stays on the server is not a backup).
* **Alert threshold** of the timer check: largest observed gap + 2 hours.
* The backup folder is mode 700. `pg_dump` runs as `PG_USER` (default `postgres`).
* Without a configured database list, the databases are: Odoo's `db_name`, otherwise all.

## Configuration keys (`/etc/default/odoo-backup.conf`)

`DEST`, `FORMAT`, `DATABASES`, `ODOO_CONF`, `LANGUAGE`, `FILESTORE_DIR`, `PG_USER`, `KEEP_RECENT_DAYS`, `KEEP_DAILY`, `KEEP_WEEKLY`, `KEEP_MONTHLY`, `REMOTE`, `ENCRYPT_TO`, `TIMER_TIME` (one or more `HH:MM`). The file is created on first run, read without being executed.

## Encrypting the copy off the server

The server only has public keys: it encrypts the copy but cannot read it again. The local backups stay in clear (folder 700), so `--test-restore` still works without the private key.

1. On your own computer, **never on the server**, create two key pairs (main and spare): `age-keygen -o odoo-backup-1.key` and `age-keygen -o odoo-backup-2.key`.
2. Keep the two files in two different places. **Without one of these keys, an encrypted copy can no longer be read.**
3. Put both public keys in `/etc/default/odoo-backup.conf`: `ENCRYPT_TO=age1... age1...`
4. Run `sudo odoo-backup.sh`, then check on your computer that the copy can be read: `age -d -i odoo-backup-1.key FILE.zip.age > db.zip && unzip -tq db.zip`

Restore: `sudo odoo-backup.sh --restore FILE.zip.age --identity odoo-backup-1.key --db NAME`, then remove the key from the server. The copies already sent in clear stay on the remote server until they expire: delete them by hand once the encrypted copy is proven.

## Options
<!-- AIDE:DEBUT -->
```text
Usage: odoo-backup.sh [OPTION]...   (without option: back up all configured or detected databases)

Options (in alphabetical order):
  --anonymize                  anonymizes what is displayed (IP addresses, emails, identifiers, tokens) with stable pseudonyms; key ANONYMIZE
  --changelog                  show the change log
  -c, --config FILE            this configuration file ALONE (default: /etc/default/odoo-backup.conf, then
                               ~/.odoo-backup.conf if it exists; the command line takes precedence)
  --config-merge               rewrite the configuration file from the NEW default configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then exit
  --db NAME                    a single database (with --restore: name of the created database)
  --dest DIR                   another backup folder (DEST= in the configuration)
  --dry-run                    show what would be done, writing nothing
  --format zip|tar.xz          archive format (default: zip, importable by the Odoo page)
  -h, --help                   show this help and exit
  --identity FILE              age private key that decrypts a .age copy (with --restore); bring it for the restoration only, never leave it on the server
  --install-timer              automatic backups at the TIMER_TIME times (systemd), once or several times a day
  --lang LANG                  display language: en or fr (default: LANGUAGE of the configuration file, otherwise LC_ALL / LC_MESSAGES / LANG)
  --list-db                    list of the databases: size, filestore, creation, last change, latest archive, used by Odoo or not (read only)
  --menu                       interactive menu of the common operations (dialog if installed; terminal required)
  --report-err                 print at the end an error report to copy and paste (program, version, server,
                               failures, warnings); disables colours and interactive questions
  --restore FILE               restore a .zip or .tar.xz archive, or its encrypted .age copy with --identity (never overwrites: an existing database or filestore
                               = refusal)
  --status                     backups present, age of the latest, timer, copy off the server
  --test-restore               restore the latest backup into a temporary database, check, delete
  --theme N                    color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (THEME in the configuration)
  --times "HH:MM ..."          times of the automatic backups, one or more per day (e.g. --times "09:00 16:00 23:00";
                               default: TIMER_TIME of the file) — to be used with --install-timer
  --uninstall-timer            remove the automatic backup
  -v, --verbose                show every external command run (psql, pg_dump, tar, rsync, systemctl)
  --version                    show the version and exit

Configuration (/etc/default/odoo-backup.conf, created on first run, THEN ~/.odoo-backup.conf if it exists; read without being
executed: only the keys below are kept; --dest, --format and --db take precedence over the files):
  DEST=/var/backups/odoo        backup folder (mode 700)
  FORMAT=zip                    zip (importable by the Odoo page) or tar.xz
  DATABASES=                    databases to back up, separated by spaces (empty: those of the running Odoo, then db_name, otherwise all)
  ODOO_CONF=                    Odoo configuration (empty: known ERPLibre locations)
  LANGUAGE=auto                 display language: en, fr or auto (follow LC_ALL / LANG)
  FILESTORE_DIR=                folder containing the filestores (empty: searched at the first backup, then written here)
  PG_USER=postgres              system account used for pg_dump (empty: the current user)
  KEEP_RECENT_DAYS=2            keep ALL backups of the last N days (useful with several backups per day)
  KEEP_DAILY=7 KEEP_WEEKLY=4 KEEP_MONTHLY=6   retention: then the last one of each day, ISO week, month
  REMOTE=                       optional rsync copy, e.g. root@backup-server.example:/srv/backups/odoo
  ENCRYPT_TO=                   age public keys (age1...), separated by spaces: the REMOTE copy is encrypted (.age); empty: copy in clear
  TIMER_TIME=02:30              times of the automatic backup: one or more HH:MM (e.g. TIMER_TIME=09:00 16:00 23:00)
```
<!-- AIDE:FIN -->
