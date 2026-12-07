# odoo-mail-retry.py - list and resend failed e-mails

Reads PostgreSQL (root) and lists Odoo e-mails in **exception** state ("Delivery failed"): subject, date, recipients (masked unless `--details`) and a cause classified as *transient* or *PERMANENT*. Then a menu offers: `t` all, `l` a batch of the oldest N (`--batch`), `c` choose, `N` none.

```bash
odoo-mail-retry.py --db mydb --days 30
odoo-mail-retry.py --resend --yes --batch 10     # non-interactive, oldest 10
odoo-mail-retry.py --sent 20                     # latest 20 SENT e-mails
```

* "Resend" only puts the state back to *Outgoing* (like the "Retry" button); Odoo's scheduled action sends them.
* It is the **only program of the suite that writes to Odoo's database**, guarded by `state = 'exception'`, with confirmation, and every action is recorded in `/var/lib/nginx-tools/mail-retry.log`. Writing straight to SQL does not clear Odoo's parameter cache: do not use it to change settings.
* Schema note: `mail.mail` inherits `mail.message` (`_inherits`), so the **subject** is in `mail_message.subject`.
* Never resends without a terminal unless `--resend --yes`.

## Invalid addresses of registrations

Before the failed e-mails, the program lists the event registrations whose e-mail address is invalid or misspelled, with the suggested correction (`marie@hotmail'com` -> `marie@hotmail.com`, `hotmial.com` -> `hotmail.com`). The menu fixes them all (`a`), or one by one (`c`: Enter accepts the suggestion, or type another address, `s` skips); `--invalid-emails` shows only them, `--fix --yes` applies the suggestions without questions. A fix updates, in one transaction, the registration, its contact (only if it holds the same wrong address) and the failed e-mails of that registration, which go back to *Outgoing*. The login of an Odoo account is never changed. A failed e-mail addressed to an invalid address is shown with that cause: resent as is it would fail again.

## Options
<!-- AIDE:DEBUT -->
```text
usage: odoo-mail-retry.py [--anonymize] [--batch N] [--changelog] [-c FILE] [--config-merge]
                          [--days N] [--db NAME] [--details] [--fix] [-h] [--interval SECONDS]
                          [--invalid-emails] [--lang LANG] [--menu] [--no-prompt] [--report-err]
                          [--resend] [--sent N] [--theme N] [-v] [--version] [--yes]

List of the Odoo e-mails not sent (title, date, recipients, cause), then offer to resend them.

options:
  --anonymize         Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                      with stable pseudonyms; key ANONYMIZE
  --batch N           Size of a resend batch (choice « l » of the menu: the N oldest; default 10);
                      with --resend --yes: resends only the N oldest
  --changelog         Show the change log
  -c, --config FILE   This configuration file ALONE (default: /etc/default/odoo-mail-retry.conf,
                      then ~/.odoo-mail-retry.conf; keys BATCH, DAYS, DB, DETAILS, LANGUAGE,
                      NO_PROMPT)
  --config-merge      Rewrite the configuration file from the NEW default configuration (example
                      of the current language), keeping the values set in the file read until now;
                      the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file
                      only). Then exit
  --days N            E-mails of the last N days (default: 30)
  --db NAME           Odoo database (default: all databases that have e-mails)
  --details           Full recipient addresses (masked by default)
  --fix               With --yes: fix the invalid addresses of the registrations with the
                      SUGGESTED correction and resend their e-mails, without questions
  -h, --help          show this help message and exit
  --interval SECONDS  Resend ONE e-mail at a time, waiting for Odoo to send it and SECONDS between
                      two e-mails (0: all at once, as before; key INTERVAL)
  --invalid-emails    Only the event registrations whose e-mail address is invalid
                      (marieb.essai@gmail'com, gmial.com…) with the suggested correction, then the
                      offer to fix the registration and its contact and to resend the e-mail
  --lang LANG         Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --menu              interactive menu of the common operations (dialog if installed; terminal
                      required)
  --no-prompt         List only: no question, even on a terminal
  --report-err        Print at the end an error report to copy and paste (program, version,
                      server, failures, warnings)
  --resend            With --yes: resend without asking
  --sent N            Shows the N latest SENT e-mails (title, date, recipients) and exits, without
                      the list of failures
  --theme N           Color theme: 0 = the colors of the terminal (default); 1 = dark background;
                      2 = light background; 3 = dark background, high contrast; 4 = light
                      background, high contrast (THEME in the configuration file or in app-
                      default.conf)
  -v, --verbose       Show each external command run
  --version           show program's version number and exit
  --yes               With --resend: confirm the resend (without it, never resend without a
                      terminal)
```
<!-- AIDE:FIN -->
