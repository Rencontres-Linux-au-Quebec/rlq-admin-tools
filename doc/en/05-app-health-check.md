# app-health-check.py - health of nginx + application

Probes the web stack and reports `[OK]`, `[ATTN]`, `[FAIL]` per check: the application's health URL (`/web/health` for Odoo), key pages, TLS, sensitive files that must be refused, and the e-mail path for alerts (`--check-email-dns`, `--test-email`).

`--target` is required: `local` (from the server, through 127.0.0.1 and the local nginx) or `external` (through the public name).

```bash
app-health-check.py --target local
app-health-check.py --target external --report-err
app-health-check.py --check-email-dns            # SMTP relay, MX, SPF, DMARC, DKIM - prints the records to add
app-health-check.py --test-email                 # DNS checks, then really sends a test e-mail
app-health-check.py --create-config              # detect values on this server and write /etc/default/app-health-check.conf
```

## Configuration

`--create-config [PATH]` detects values (application, ports, names) and writes the default file (`--force` replaces an existing one after making a backup copy). Keys: `APP`, `LANGUAGE`, `TARGET`, `VERBOSE`. Application-specific behavior comes from the profile `apps/odoo.conf` / `apps/bbb.conf` (overridable in `/etc/default/nginx-tools-odoo.conf` / `-bbb.conf`). On BigBlueButton and YunoHost (`apps/yunohost.conf`), when `ODOO_PUBLIC_HOST` is empty (Odoo variables commented out), the program reads the `server_name` names of `nginx -T`: YunoHost checks HSTS and the TLS certificate of each site, BigBlueButton uses the first name. On Odoo, `ODOO_PUBLIC_HOST` stays required (`--create-config` detects it).

## Options
<!-- AIDE:DEBUT -->
```text
usage: app-health-check.py [--anonymize] [--app NAME] [--changelog] [--changes]
                           [--check-email-dns] [-c FILE] [--config-merge] [--create-config [PATH]]
                           [--force] [-h] [--json] [--lang LANG] [--menu] [--report-err]
                           [--target {local,external}] [--test-email] [--theme N]
                           [--traversal-only] [-v] [--version]

Health check of nginx + Odoo

options:
  --anonymize           Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                        with stable pseudonyms; key ANONYMIZE
  --app NAME            Application behind nginx (profile apps/NAME.conf: odoo, bbb…) — detected
                        automatically by default
  --changelog           Show the change log (version numbers in color on a terminal)
  --changes             Add to the report what changed since the previous run (new failures,
                        resolved checks); every run is saved
  --check-email-dns     Check the alert e-mail: SMTP relay, MX, SPF, DMARC, DKIM (records to add)
  -c, --config FILE     This configuration file ALONE (default: /etc/default/app-health-
                        check.conf, then ~/.app-health-check.conf; command-line options in the
                        file: APP, LANGUAGE, TARGET, VERBOSE)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --create-config [PATH]
                        Create the configuration file by detecting the values on this server
                        (default: /etc/default/app-health-check.conf)
  --force               With --create-config: replace an existing file (backup copy made)
  -h, --help            show this help message and exit
  --json                Print the results as JSON on standard output (the readable text goes to
                        standard error)
  --lang LANG           Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --menu                interactive menu of the common operations (dialog if installed; terminal
                        required)
  --report-err          Print at the end an error report to copy and paste (program, version,
                        server, failures, warnings)
  --target {local,external}
                        Connection mode (required, except with --create-config)
  --test-email          DNS checks of the e-mail, then actually send a test e-mail
  --theme N             Color theme: 0 = the colors of the terminal (default); 1 = dark
                        background; 2 = light background; 3 = dark background, high contrast; 4 =
                        light background, high contrast (THEME in the configuration file or in
                        app-default.conf)
  --traversal-only      Only the traversal test of the query string (--target required): one line
                        [OK] or [FAIL]; run by nginx-hardening.sh --update
  -v, --verbose         Show the Odoo version, the database, and each HTTP request
  --version             show program's version number and exit
```
<!-- AIDE:FIN -->
