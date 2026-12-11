# odoo-warmup.py - warm Odoo's caches after a restart

After a restart the first visitors pay for compiling assets, loading registries and rendering pages. This program requests, in order: public pages (in each site language), linked pages, assets, then - with an administration login - the web client, menus, `get_views` of the main models, and the public pages of the latest events and surveys. Calls to the administration API are repeated in parallel (`--repeat`) because an Odoo with several workers warms one process per request.

```bash
odoo-warmup.py                              # warm http://127.0.0.1:8069 (bypasses nginx)
odoo-warmup.py --wait 300 --latest 5 --links 6 --site-languages fr,en
odoo-warmup.py --install-service --service erplibre.service   # run after every start of the unit
odoo-warmup.py --uninstall-service
```

## Administration warm-up

Create a dedicated Odoo user and an API key stored in a file with mode 0600; set `LOGIN`, `KEY_FILE`, `DB` in `/etc/default/odoo-warmup.conf`. Without them only public pages are warmed. Extra public paths: one per line in `/etc/default/odoo-warmup-pages.conf` (created at first run).

## Several workers

Odoo compiles the QWeb templates of a page in each worker, the first time this worker shows it. The loaded pages are therefore asked again by several lanes in parallel, each with its own session (`WORKER_LANES`, `--worker-lanes`). By default there is one lane for two workers: the other workers stay free for the visitors who arrive during the warm-up. `0` disables this step.

The static files are asked straight to Odoo. With the server-wide module `rlq_preload_statics` (rlq-odoo-addons repository), the Odoo master lists the static folders before it starts the workers: each file is then asked once, as a check. Without this module, each file is asked twice per worker.

Each warm-up is written in `/var/lib/odoo-warmup/runs`: `app-log-live.py` names its requests "odoo-warmup.py" and sums them up in one line (`--warmup-lines` to see them one by one).

## Options
<!-- AIDE:DEBUT -->
```text
usage: odoo-warmup.py [--anonymize] [--changelog] [-c FILE] [--config-merge] [--db NAME]
                      [--delay SECONDS] [-h] [--lang LANG] [--latest N] [--links N] [--menu]
                      [--pages-file FILE] [--profile SECONDS] [--repeat N] [--report-err]
                      [--service UNIT] [--site-languages LIST] [--install-service]
                      [--uninstall-service] [--theme N] [--url URL] [-v] [--version] [--wait SECONDS]
                      [--worker-lanes N]

Warms up the Odoo cache (public pages, assets, administration screens) after a restart.

options:
  --anonymize           Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                        with stable pseudonyms; key ANONYMIZE
  --changelog           Show the change log
  -c, --config FILE     This configuration file ONLY (default: /etc/default/odoo-warmup.conf, then
                        ~/.odoo-warmup.conf ; keys URL, HOST, DB, LOGIN, KEY_FILE, PAGES,
                        PAGES_FILE, LANGS, MODELS, REPEAT, WAIT, SERVICE, LANGUAGE)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --db NAME             Odoo database for administration (required with LOGIN if Odoo has several
                        databases)
  --delay SECONDS       With --install-service: seconds after the start of the Odoo unit before
                        the warm-up runs (default: 120); reinstall to change it
  -h, --help            show this help message and exit
  --lang LANG           Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --latest N            Also warms up the public pages of the N latest events and surveys, read
                        with the administration session (default: 5; 0: none). Key LATEST
  --links N             Also loads N linked pages found in the public pages (event pages,
                        surveys…) (default: 6; 0: none). Key LINKS
  --menu                interactive menu of the common operations (dialog if installed; terminal
                        required)
  --pages-file FILE     File of additional public pages, one path per line (default:
                        /etc/default/odoo-warmup-pages.conf; created at first run). Key PAGES_FILE
  --profile SECONDS     Samples the Python of the Odoo processes during the warm-up for SECONDS
                        with py-spy, installed if missing (default: 60; 0: none; root). Key
                        PROFILE
  --repeat N            Parallel passes of each administration call (default: 4) : touche
                        plusieurs processus d'Odoo
  --report-err          Print at the end an error report to copy and paste (program, version,
                        server, failures, warnings)
  --service UNIT        Odoo systemd unit for --install-service and --uninstall-service (default: the
                        unit that runs the Odoo Python process, else SERVICE of the configuration)
  --site-languages LIST
                        Site languages warmed up for every public page, comma-separated (default:
                        fr,en,es; none: none). Key LANGS
  --install-service     Install a separate unit that runs the warm-up after every start of the
                        Odoo unit (root; a former drop-in is removed)
  --uninstall-service      Remove the warm-up unit installed by --install-service (and a former drop-
                        in)
  --theme N             Color theme: 0 = the colors of the terminal (default); 1 = dark
                        background; 2 = light background; 3 = dark background, high contrast; 4 =
                        light background, high contrast (THEME in the configuration file or in
                        app-default.conf)
  --url URL             Odoo address (default: automatic detection from the Odoo configuration
                        file and the listening Odoo processes, then http://127.0.0.1:8069 ;
                        bypasses nginx)
  -v, --verbose         Show each external command run
  --version             show program's version number and exit
  --wait SECONDS        Waits for Odoo to answer for 20 seconds at most (default) before warming
                        up
  --worker-lanes N      Lanes in parallel that ask the pages again, so that several workers
                        compile them (default: half of the Odoo workers; 0: none). Key
                        WORKER_LANES
```
<!-- AIDE:FIN -->
