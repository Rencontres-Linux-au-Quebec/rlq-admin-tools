# app-log-check.py - analysis of Odoo's journal

Reads the systemd journal of the Odoo service (auto-detected among `erplibre.service`, `erplibre_erplibre.service`; or `--service`; `--namespace` if the unit uses `LogNamespace=`) and sorts what it finds into numbered sections: protocol attacks, Python tracebacks grouped by signature [2], other errors [3], known noise, diagnostics [5], undelivered e-mails.

By default it analyses what is new since the last run; `--full-history` takes the whole available history; `--last HOURS` restricts the window.

```bash
app-log-check.py                        # new since the last run
app-log-check.py --errors-only --full-trace
app-log-check.py --by-hour --days 7 --top 15   # problems by hour and by day; does not use or move the saved position
```

## Reading `--by-hour`

It reports errors, error pages and "Session expired" with their peaks. A flood of thousands of "Session expired" lines usually comes from **one tab left open**, not from a server fault: the report says whether one client or several are involved and whether peaks match restarts. Two addresses for one account mean one account on two devices, not "several clients"; Odoo CE allows several simultaneous sessions per account - if a login on one device invalidates another, look for a module.

## Undelivered e-mails

Typical causes diagnosed (read-only; Odoo is never modified): 452 "Maximum number of messages per session" (lower `mail.session.batch.size`), 503 "Multiple MAIL commands" (cascade of the 452), sender rejected (outgoing server with a *From filter*, `mail.default.from`, `mail.catchall.domain`). Use `odoo-mail-retry.py` to resend.

## Options
<!-- AIDE:DEBUT -->
```text
usage: app-log-check.py [--anonymize] [--app NAME] [--by-hour] [--changelog] [-c FILE]
                        [--config-merge] [--days N] [--errors-only] [--full-trace] [-h] [--full-history]
                        [--lang LANG] [--last HOURS] [--menu] [--namespace NAMESPACE]
                        [--report-err] [--service SERVICE] [--theme N] [--top N] [-v] [--version]

Analyzes Odoo's systemd log for protocol attacks and Python tracebacks.

options:
  --anonymize           Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                        with stable pseudonyms; key ANONYMIZE
  --app NAME            Application behind nginx (profile apps/NAME.conf: odoo, bbb…) — detected
                        automatically by default
  --by-hour             Report of problems BY HOUR AND BY DAY (errors, error pages, « Session
                        expired » and their peaks) over the last --days days; neither uses nor
                        modifies the saved position
  --changelog           Show the changelog
  -c, --config FILE     Configuration file to read ALONE (otherwise: /etc/default/app-log-
                        check.conf, then the personal file .app-log-check.conf; options in
                        UPPERCASE: APP, DAYS, ERRORS_ONLY, FULL_TRACE, LANGUAGE, NAMESPACE,
                        SERVICE, TOP, VERBOSE)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --days N              With --by-hour: days analyzed (default: 7)
  --errors-only         Only the DETAIL of the errors: Python tracebacks [2], other errors [3] and
                        diagnostics [5] (no protocol attacks, no known noise, no summary)
  --full-trace          Show the full traceback for each group (not just an example)
  -h, --help            show this help message and exit
  --full-history                Analyze the whole available history of the log
  --lang LANG           Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --last HOURS          Restrict to the last HOURS hours
  --menu                interactive menu of the common operations (dialog if installed; terminal
                        required)
  --namespace NAMESPACE
                        Journal namespace to query (e.g. 'odoo' if the service was isolated via
                        LogNamespace=). Without this option: default namespace (behavior from
                        before any isolation).
  --report-err          Print at the end an error report to copy and paste (program, version,
                        server, failures, warnings)
  --service SERVICE     Systemd unit to query (default: auto-detection among erplibre.service,
                        erplibre_erplibre.service)
  --theme N             Color theme: 0 = the colors of the terminal (default); 1 = dark
                        background; 2 = light background; 3 = dark background, high contrast; 4 =
                        light background, high contrast (THEME in the configuration file or in
                        app-default.conf)
  --top N               With --by-hour: pages and messages shown (default: 15)
  -v, --verbose         Show each external command run (journalctl, systemctl)
  --version             show program's version number and exit
```
<!-- AIDE:FIN -->
