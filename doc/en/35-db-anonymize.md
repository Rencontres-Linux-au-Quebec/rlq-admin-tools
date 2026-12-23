# db-anonymize.py - anonymized copy of an Odoo database for the development server

`db-anonymize.py` makes an **anonymized copy** of an Odoo database: the names, e-mail addresses and phone numbers of **all the contacts** are replaced by false ones. The result is a `.zip` in the format of Odoo, really imported once into a temporary database before it is announced. The source database is only read.

> **Rights**: root to read a database of the server (`pg_dump` as `postgres`) and for the import test. A readable archive (`--input`) can be anonymized without root, with `--dest` and without the import test.

## Getting started

On the **production** server, so that the real data never leaves it:

```bash
sudo db-anonymize.py --db my_base                                  # the database of the server
sudo db-anonymize.py --db my_base --keep-users me@example.org      # keeping your account, to log in
sudo db-anonymize.py --input /var/backups/odoo/my_base/my_base_2026-12-23_020000.zip   # an existing backup
```

The result goes to `/var/lib/db-anonymize/`. Under `sudo` it belongs to your account, so that you can copy it.

On the **development** server:

```bash
sudo odoo-backup.sh --restore my_base_anonymized_2026-12-23_091500.zip --db my_base_dev
```

or the page `/web/database/manager` of Odoo, button Restore, box "Neutralize" checked.

## What is replaced

| Data | Result |
|---|---|
| Name of a contact | `Camille Sapin 1532` (the number is the one of the contact), `Groupe Sapin 1532` for a company |
| E-mail address | `contact1532@example.com`; the same real address gives the same false one everywhere |
| Phone number | `+1 418-555-0123` (numbers reserved for fiction) |
| Text of the messages, tracking values, registrations, JSON, pages of the website | names, addresses and phone numbers of the contacts replaced inside the text |
| Street, social insurance number, passport, tax number, bank account | emptied or replaced; city, postal code and country kept |
| Passwords, API keys, sessions, tokens, mail servers | removed or disabled |
| Photos of people and uploaded documents | grey image, empty PDF or short text |

Kept: the name and logo of your organization, OdooBot, the images of the website, events and products, the modules and their settings.

## Logging in on the other server

The administrator account of Odoo has the login `admin` and keeps its present password. The accounts of `--keep-users` stay as they are. All the others lose their password.

## Why the import gives no error

1. Empty values stay empty, required columns stay filled, maximum lengths are respected and unique columns stay unique.
2. The lines that fail on another server are removed: rights of missing roles (`GRANT`, `OWNER TO`), settings of a newer PostgreSQL, administration extensions.
3. The result is imported into a temporary database, with an ordinary account like the one of Odoo, stopping at the **first** error. The rows of every table are then counted. On an error, **no archive is kept**.

Before that test, the program reads the archive again and looks for real values. If one is left, it names the column and keeps no archive.

The other server must have the same version of Odoo, the same modules, and the same or a newer version of PostgreSQL.

## Known limits

- A first name alone in a message ("Hello Jean"), a name of one word and the name of a person who is not a contact are not recognized in a free text. `--clear-messages` empties the messages.
- The free answers of the surveys may hold a name: `--columns survey_user_input_line.value_char_box:clear`.
- With `--filestore all`, photos and documents are kept as they are.
- The archive still holds the encrypted password of the accounts kept: handle it with care.

## Configuration

`/etc/default/db-anonymize.conf`, then `~/.db-anonymize.conf`, then the command line. Main keys: `DB`, `KEEP_USERS`, `COLUMNS`, `CLEAR_MESSAGES`, `DEST`. Every key is in `doc/en/db-anonymize.conf.example`.

## Options

<!-- AIDE:DEBUT -->
```text
usage: db-anonymize.py [--anonymize] [--changelog] [--clear-messages] [--columns LIST] [-c FILE]
                       [--config-merge] [--db NAME] [--dest DIR] [--dry-run]
                       [--email-domain DOMAIN] [--filestore safe|all] [--filestore-dir DIR] [-h]
                       [--input FILE] [--keep-addresses] [--keep-users LOGINS] [--lang LANG]
                       [--menu] [--no-import-test] [--pg-user USER] [--report-err] [--theme N]
                       [-v] [--version]

Anonymized copy of an Odoo database (names, e-mail addresses and phone numbers of all the
contacts), tested and ready to import on a development server.

options:
  --anonymize           Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                        with stable pseudonyms; key ANONYMIZE
  --changelog           Show the change log
  --clear-messages      Empty the text of all the messages and e-mails (discussions, history of
                        the records)
  --columns LIST        Rules for the columns of your own modules: TABLE.COLUMN:KIND, separated by
                        commas; kinds: clear, email, keep, name, phone, text
  -c, --config FILE     Configuration file to read ALONE (otherwise: /etc/default/db-
                        anonymize.conf, then ~/.db-anonymize.conf)
  --config-merge        Rewrite the configuration file from the new default configuration, keeping
                        the values set (copy FILE.bak-YYYYMMDD-HHMMSS), then exit
  --db NAME             Odoo database of this server to copy (default: the one of the
                        configuration of Odoo); it is only read
  --dest DIR            Folder of the results (default: /var/lib/db-anonymize)
  --dry-run             Read the source and show what it holds, write no archive
  --email-domain DOMAIN
                        Domain of the false addresses (default: example.com, which receives no
                        mail)
  --filestore safe|all  Files: safe (default) keeps the images of the website and replaces photos
                        of people and uploaded documents; all keeps every file as is
  --filestore-dir DIR   Folder that contains the filestores (default: found by itself)
  -h, --help            show this help message and exit
  --input FILE          Existing archive to anonymize instead of a database: .zip or .tar.xz of
                        odoo-backup.sh or Odoo, .sql, .dump
  --keep-addresses      Keep the streets of the contacts (removed by default; city, postal code
                        and country are always kept)
  --keep-users LOGINS   Users kept as they are (name, address, password), separated by commas:
                        your own account, to log in on the other server
  --lang LANG           Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --menu                interactive menu of the common operations (dialog if installed; terminal
                        required)
  --no-import-test      Do not import the result into a temporary database at the end
  --pg-user USER        System account of PostgreSQL (default: postgres; empty: the current
                        account)
  --report-err          Print at the end an error report to copy and paste (program, version,
                        server, failures, warnings)
  --theme N             Color theme: 0 = the colors of the terminal (default); 1 = dark
                        background; 2 = light background; 3 = dark background, high contrast; 4 =
                        light background, high contrast (THEME in the configuration file or in
                        app-default.conf)
  -v, --verbose         Show each external command run
  --version             show program's version number and exit
```
<!-- AIDE:FIN -->
