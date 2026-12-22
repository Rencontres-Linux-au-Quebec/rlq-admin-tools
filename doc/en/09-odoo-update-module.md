# odoo-update-module.sh - controlled module update

Updates Odoo modules (`rlq_*` by default) the safe way: optionally unpacks a module archive, **stops the service**, runs `odoo -u ... --stop-after-init --no-http --workers=0 --max-cron-threads=0` as the service's account under a maximum duration, **restarts** the service, waits until it listens, then warms the cache (`odoo-warmup.py`).

```bash
odoo-update-module.sh --dry-run                       # service, database, modules, commands - nothing stopped
odoo-update-module.sh --backup                        # odoo-backup.sh first; a failed backup aborts, nothing is stopped
odoo-update-module.sh --zip ~/Downloads --addons-dir /opt/odoo/addons
odoo-update-module.sh --zip rlq_module_a.zip --zip rlq_module_b.zip    # several archives: extracted one after the other; a module may be in one archive only
odoo-update-module.sh --module 'rlq_*' --module website_x --timeout 3600
```

## Auto-detection

Service: `erplibre*` or `odoo*` systemd unit (override `--service`). Database: the `-d` of the service command, else Odoo's `db_name`. Account: `User=` of the unit. Command: `odoo_bin.sh` of the service folder, else `odoo-bin`. An Odoo started by hand makes the program stop unless `--force` (it is then ignored, not stopped).

## Quiet site, copy of the modules, rollback

* **A quiet site first**: before stopping Odoo, the program checks the activity: active visitors (nginx, last 5 minutes; 1.29: only the users **logged in to Odoo** who do something else than the bus polls of a tab left open, and the addresses that make a real write, count; visitors not logged in who only read no longer count; database unreadable: every address counts), HTTP writes (POST, PUT, PATCH, DELETE except known reads, including the bus polls `/bus/...` and `/websocket`; 1.26: live chat, presence and visitor tracking are **light** writes which, like visitors, do not cancel the update at the end of the wait; `LIGHT_WRITES` adds more; 1.29: the sign-in `/web/login`, `/website_mail/is_follower`, the probes `/xmlrpc/2/db` and `/xmlrpc/2/common` and the read methods of `call_kw` (`has_access`, `name_search`, `search_count`...) are **reads**, ignored and counted in a note when the site is busy; `READ_REQUESTS` adds more; `/html_editor/bus_broadcast` is a light write), PostgreSQL sessions and locks, writes in the activity tables. As soon as there is activity, it waits (checking every 30 s) for at most `--wait-sec` seconds (`0` = a single check); without it, the delays by profile apply (60 minutes if a connected user is active, 30 minutes for anonymous visitors, shorter when activity is low). At the end of the wait the update is **cancelled**, nothing is stopped; `--force-busy` (`FORCE_BUSY=yes`) runs it anyway. `--check-activity` shows the state without changing anything. 1.27: when the site is busy, the program says **who it waits for**: each active address (with its country), the Odoo user of that address (Odoo device log, `res_device_log`) or "visitor not logged in", the number of requests and writes, then the users logged in to Odoo from another address (8 lines at most; `--anonymize` replaces them with pseudonyms). Without root, PostgreSQL is queried through « sudo -n -u postgres ».

* **1.39: connected users are never cut**: any user logged in to Odoo and active in the last `VISITOR_WINDOW` minutes, and any chat or presence write (`LIGHT_WRITES_WAIT=yes`), delays the update. If the site is still busy at the end of the wait, the update is **cancelled** and nothing is stopped. Anonymous visitors who only read do not delay it.
* **1.32: restart sooner without risk**: a write of the Odoo administration (`call_kw`: `web_save`, `action_...`) over for more than `WRITE_GRACE` seconds (60) no longer blocks: the form keeps its values in the browser and the write is over when nginx logs it. A **form being edited** (an `onchange` after the last save of the same address) blocks. `WRITE_GRACE=0`: behaviour before. Writes of the public site (`/survey/submit`...) keep the 5-minute window. Light writes (chat, presence) are only a note (`LIGHT_WRITES_WAIT=yes` to wait as before). `/web/action/load_breadcrumbs`, `/event/init_barcode_interface` and `ir.config_parameter/get_*` are reads; `mail.push.device` is a light write. An address that uses the administration (`/web/dataset/`, `/web/action/`, `/odoo`) is a "logged-in user (account not identified)", not a visitor. A check identical to the previous one takes one line ("unchanged since the previous check").
* **Copy of the modules**: the module folders are saved as a `.tar.gz` in `MODULES_BACKUP_DIR` (`/var/backups/odoo-update-module`, the last 10 kept) *before* anything changes.
* **Older versions of the archives**: when the folder of the `--zip` archive holds older versions of the same modules, the program lists them and asks `[y/N]` whether to delete them. They are deleted only after a successful update; without a terminal, with `--yes`, with `--dry-run` or without an answer within 60 seconds, nothing is deleted. An archive is offered only when every one of its modules has a strictly higher manifest version in the archive used. With `--zip *.zip` on a terminal, only the most recent version of each module is used; without a terminal, two versions of a module are refused.
* **Check after the start**: the ERROR / CRITICAL lines of Odoo's log since the restart (systemd journal and Odoo's `logfile`), after the warm-up.
* **Rollback**: after a failed update, a failed start or errors in the log - and when this run replaced the code with `--zip` - the previous module folders are put back, updated again and Odoo restarted. On a terminal it asks first (Enter = yes); unattended (cron, systemd) it is automatic; `--no-rollback` (`ROLLBACK=non`) forbids it. The site never stays stopped.
* **Ctrl+C** is answered at once, even during a 30-minute update; "yes" stops the update and restarts the service if it was running.

## Installing new modules

A module of the patterns (`rlq_*` by default) that is not yet installed in the database is **installed** in the same run, after the other modules are updated. Before the installation, the program checks that all its dependencies are known to the database or present in `addons_path` with an installable manifest. If a dependency is missing, the module is left out and the program names the missing one.

- The installation has its own command and its own log (`...-installation.log`).
- It is never rolled back. If it fails, the modules already updated stay in service, the program exits with code 1 and names the log to read.
- `--i18n-overwrite` is only passed to the update: a new module has no loaded translation to replace yet.
- `--no-install` (key `INSTALL_MISSING=no`) forbids the installation: only the modules already installed are updated.

## List of applications (`--update-list`)

1.41: `--update-list` does what the button Apps > Update Apps List does (developer mode), **without stopping Odoo**: a separate `odoo shell`, under the account of the service, without HTTP, worker nor cron, calls `update_list()` then commits. It shows the number of modules updated and added, then the modules left **without code on the disk** (state "uninstallable"): their icon answers 404 when the Apps menu is opened. `--dry-run` shows the command without running it.

1.42: the list shows the modules **not installed whose code is no longer on the disk** (no folder in the `addons_path`): their icon answers 404. Updating the list does not remove them (it never marks a module that disappeared from the disk), so they stay in Apps. `--remove-missing` removes them from the database (`ir.module.module` and their identifiers `base.module_NAME`), after a [y/N] confirmation on a terminal, or with `--yes`. An installed module is never removed, and a module that comes back on the disk is added again by the next update of the list.

## What to check after

Update logs are kept `LOG_KEEP_DAYS` days. A successful `-u` followed by a clean warm-up is the real signal for modules with XML/view changes; read the printed log path if anything fails.

## Configuration keys

`ADDONS_DIR`, `BACKUP`, `BUSY_VISITORS` (3), `VISITOR_WINDOW` (5), `WAIT_CONNECTED` (60), `WAIT_CONNECTED_LOW` (3), `WAIT_ANONYMOUS` (30), `WAIT_ANONYMOUS_LOW` (2), `LOW_REQUESTS` (10), `CONNECTED_WINDOW` (15), `COMMAND`, `DATABASE`, `LANGUAGE`, `MODULES`, `MODULES_BACKUP_DIR`, `ODOO_CONF`, `ODOO_DIR`, `ROLLBACK`, `RUN_USER`, `SERVICE`, `ZIP`, `WARMUP`, `TIMEOUT` (1800 s), `WAIT` (90 s), `WAIT_SEC` (empty: delays by profile), `FORCE_BUSY` (no).

## Options
<!-- AIDE:DEBUT -->
```text
Usage : odoo-update-module.sh [OPTION]...   (no option: update the rlq_* modules of the service's database, then restart)

Options (in alphabetical order):
  --addons-dir DIR             folder where the modules' .zip archive is unpacked (often an addons folder); default: ADDONS_DIR, else the addons_path folder
                               that already holds these modules
  --anonymize                  anonymizes what is displayed (IP addresses, emails, identifiers, tokens) with stable pseudonyms; key ANONYMIZE
  --backup                     back up the database first (odoo-backup.sh --db DB); failure = abort, nothing is stopped
  --busy-visitors N            no effect since 1.39: any connected active user delays the update; kept for compatibility (BUSY_VISITORS)
  --changelog                  show the change log
  --check-activity             current state of the site (visitors, HTTP writes, PostgreSQL database), changes nothing: 0 = quiet, 3 = busy
  -c, --config FILE            this configuration file ONLY (default: /etc/default/odoo-update-module.conf, then
                               ~/.odoo-update-module.conf if it exists; the command line has priority)
  --config-merge               rewrite the configuration file from the NEW default configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then exit
  --db NAME                    database to update (default: the « -d » of the service command, else Odoo's db_name)
  --dry-run                    show what would be done (service, database, modules, commands), without stopping or writing anything
  --force                      carry on despite an Odoo started by hand (it is then ignored, not stopped)

  -h, --help                   show this help and quit
  --i18n-overwrite             replace the translations already loaded in the database with those of the .po files of the modules (Odoo option --i18n-overwrite);
                               without it, a translation already loaded is kept even when the module corrects it
  --lang LANG                  display language: en or fr (default: LANGUAGE of the configuration file, else LC_ALL / LC_MESSAGES / LANG)
  --menu   interactive menu of the common operations (dialog if installed; terminal required)
  --module PATTERN             module to update; pattern accepted (« rlq_* »), repeatable option (default: MODULES, i.e. rlq_*)
  --no-install                 never install a module of the patterns that is not yet in the database (key INSTALL_MISSING=no); otherwise it is installed after the other modules are updated (see « Installing new modules »)
  --no-rollback                never an automatic rollback (key ROLLBACK=no); otherwise, after errors (update, start, service log),
                               the modules are put back in their previous version (copy taken before unpacking), updated again, and Odoo restarted
  --no-warmup                  do not warm up Odoo's cache after the restart (key WARMUP=non); otherwise odoo-warmup.py loads the public pages,
                               the latest events and surveys, the administration screens (settings: /etc/default/odoo-warmup.conf)
  --odoo-conf FILE             Odoo configuration (default: ODOO_CONF, else config.conf of the service folder, else known locations)
  --remove-missing             like --update-list, then REMOVES from the database the modules not installed whose code is no longer on the disk (their
                               icon answers 404 in the Apps menu); confirmation [y/N] on a terminal, --yes otherwise; an installed module is never removed
  --report-err                 show an error report to copy-paste at the end (program, version, server,
                               failures, warnings); disables colours and interactive questions
  --restart-only               restart Odoo WITHOUT updating modules: wait for a quiet site, stop, start, first answer,
                               warm-up, check of the journal, durations (change of odoo.conf or of run.sh, TMPDIR...)
  --restart-postgresql         like --restart-only, and also restarts PostgreSQL between the stop and the start of Odoo (setting that needs it,
                               e.g. shared_preload_libraries); waits until it accepts connections before starting Odoo again
  --service NAME               Odoo systemd service (default: SERVICE, otherwise auto-detected: erplibre* or odoo*)
  --stop-only                  stop Odoo cleanly WITHOUT restarting it (after waiting for a quiet site): useful just before stopping the container or the server; no module is touched
  --stop-postgresql            like --stop-only, and also stops PostgreSQL after Odoo (service PG_SERVICE); nothing is restarted: for a clean stop before stopping the container or the server
  --install-service           install the clean-stop systemd service (odoo-wait-low-activity.service): waits for a quiet site before the system shuts down; systemd then stops Odoo and PostgreSQL; nginx stays up until Odoo has stopped (drop-in erplibre.service.d, After=nginx.service); --dry-run shows the unit without writing it; asks for confirmation (--yes: no question)
  --uninstall-service             disable and remove the clean-stop service (odoo-wait-low-activity.service) written by --install-service; asks for confirmation (--yes: no question)
  --theme N                    color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (THEME in the configuration)
  --timeout SECONDS            maximum duration of the update (default: TIMEOUT, i.e. 1800)
  --update-list                update the list of applications of Odoo (like Apps > Update Apps List), WITHOUT
                               stopping Odoo: "odoo shell" under the account of the service; shows the modules not installed whose code is no longer on the disk
  --user NAME                  account the update runs under (default: User= of the service)
  -v, --verbose                show every external command run (systemctl, runuser, odoo, ss)
  --version                    show the version and quit
  --visitor-window MIN         window for counting active visitors, in minutes (default: VISITOR_WINDOW, i.e. 5)
  --wait-sec N                 maximum wait for a quiet site, in seconds (WAIT_SEC): with --check-activity, waits at most N s for a calm site; for an update or a restart, replaces the delays by profile; 0 = a single check
  --yes                        confirms --remove-missing without a question (required without a terminal)
  --zip FILE                   modules' .zip archive to unpack before the update (a file, or a folder: the newest one); repeatable option:
                               several archives, unpacked in order; a module can be in only one; default: ZIP, else the newest
                               « MODULE*.zip » of the current folder; « non »: unpack nothing; when the folder holds older versions of the
                               same modules, offers to delete them after a successful update (question [y/N], never with --yes)

Configuration (/etc/default/odoo-update-module.conf, created on first run, THEN ~/.odoo-update-module.conf if it exists; read without being
executed; the command line overrides the files):
  ADDONS_DIR=                   folder to unpack the .zip archive into (empty: the addons_path folder that already holds the modules)
  BACKUP=non                    back up first (oui / non)
  BUSY_VISITORS=3               no effect since 1.39 (any connected active user delays the update); kept for compatibility
  VISITOR_WINDOW=5              window for counting active visitors, in minutes
  COMMAND=                      Odoo command (empty: ./odoo_bin.sh of the service folder, else odoo-bin)
  DATABASE=                     database (empty: the « -d » of the service, else Odoo's db_name)
  LANGUAGE=auto                 display language: en, fr or auto (follow LC_ALL / LANG)
  MODULES=rlq_*                 modules to update, separated by spaces (patterns accepted)
  MODULES_BACKUP_DIR=/var/backups/odoo-update-module   copies of the modules BEFORE the update (.tar.gz, the last 10 kept): basis of the rollback
  ODOO_CONF=                    Odoo configuration (empty: config.conf of the service folder, else known locations)
  ODOO_DIR=                     Odoo folder (empty: WorkingDirectory= of the service)
  ROLLBACK=oui                  rollback of the modules after errors (yes / no); a question on a terminal, automatic otherwise
  RUN_USER=                     account of the update (empty: User= of the service)
  SERVICE=                      Odoo systemd service (empty: auto-detected among erplibre* and odoo*, otherwise erplibre_erplibre.service)
  ZIP=                          modules' .zip archive(s) (file or folder, several separated by spaces; empty: newest « MODULE*.zip » of the current folder; non: none)
  WARMUP=oui                    warm up Odoo's cache after the restart (odoo-warmup.py); non = same as --no-warmup
  TIMEOUT=1800                  maximum duration of the update, in seconds
  WAIT=90                       maximum wait for startup (service active, then port listening), in seconds
  PG_SERVICE=postgresql         systemd service of PostgreSQL restarted by --restart-postgresql
  WAIT_SEC=                     maximum wait for a quiet site, in seconds (empty: delays by profile below; 0 = a single check)
  WAIT_CONNECTED=60             maximum wait, in minutes, when a logged-in user is active
  WAIT_CONNECTED_LOW=3          same when activity is low (fewer than LOW_REQUESTS requests)
anonymous visitors
  WAIT_ANONYMOUS_LOW=2          same when activity is low
  LIGHT_WRITES=                 more light HTTP writes (regular expression of the addresses, without the first "/"): like visitors, they do not cancel the update
  LIGHT_WRITES_WAIT=yes         a light write (chat, presence) delays the update; if it goes on, the update is cancelled (yes / no; no: a note only)
  READ_REQUESTS=                more read-only POST requests (regular expression of the addresses, without the first "/"): ignored, they neither delay nor cancel the update
  LOW_REQUESTS=10               low activity: fewer than N requests (robots excluded) in the VISITOR_WINDOW window
  CONNECTED_WINDOW=15           a logged-in user counts only if active in the last N minutes (a still-valid session is ignored)
  FORCE_BUSY=non                update anyway if the site stays busy (default: no: the update is cancelled)
  WRITE_GRACE=60                a write of the Odoo administration (call_kw) over for more than N seconds no longer blocks, unless a form
                               is being edited again (onchange after it); 0 = every write of the last 5 minutes blocks (as before)
```
<!-- AIDE:FIN -->
