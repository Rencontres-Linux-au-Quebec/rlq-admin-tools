# odoo-docs.py - publish this documentation inside Odoo

Writes the documentation (`doc/en`, `doc/fr`) **into Odoo itself**, through the external API (XML-RPC with an API key), so it stays up to date with the programs: each page embeds the real `--help` of its program. Two targets, chosen with `--target`:

| Target | Where | Needs |
|---|---|---|
| `wiki` | pages of the OCA module **document_page** (repository *OCA/knowledge*): root category -> *English* / *Français* -> one page per document | `document_page` installed |
| `website` | website pages `/docs/<lang>/<page>` (QWeb view + `website.page`) | `website` installed |

```bash
odoo-docs.py --check --target wiki          # validate only: nothing published
odoo-docs.py --target wiki --dry-run        # show what would be created / updated
odoo-docs.py --target wiki                  # publish (idempotent: re-run at each release)
odoo-docs.py --target website               # same content as website pages
```

## Validation before writing (wiki)

The program refuses to write unless it has verified that `document_page` is **installed and works**: module state `installed` (version shown); models `document.page` and `document.page.history`; fields `name`, `type`, `parent_id`, `content` (writable); `create` / `write` / `unlink` rights of the account; then a **real round trip** on a temporary category and page (create, edit, read back, history count, delete - deleted even on failure). `--dry-run` skips the write test.

## Configuration

`/etc/default/odoo-docs.conf`, then `~/.odoo-docs.conf` (keys `API_KEY`, `DB`, `DOCS_DIR`, `LANGUAGE`, `LOGIN`, `ROOT`, `TARGET`, `URL`; model: `doc/odoo-docs.conf.example`). The API key (`chmod 600`) may also come from `ODOO_API_KEY`. Updates are idempotent: a page is found by name and parent and rewritten only when its content changed (revision summary `odoo-docs.py <version>`).

## Options
<!-- AIDE:DEBUT -->
```text
usage: odoo-docs.py [--anonymize] [--api-url URL] [--changelog] [--check] [-c FILE]
                    [--config-merge] [--db NAME] [--docs-dir DIR] [--dry-run] [-h] [--lang LANG]
                    [--login USER] [--menu] [--output DIR] [--report-err] [--root NAME]
                    [--target wiki|website|markdown] [--theme N] [-v] [--version]

Publishes the suite's documentation (doc/en, doc/fr) into Odoo: wiki of the document_page module
(OCA) or website pages.

options:
  --anonymize           Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                        with stable pseudonyms; key ANONYMIZE
  --api-url URL         Odoo address (e.g. https://erp.example.org); URL key of the configuration
                        file
  --changelog           Show the change log
  --check               Validate only: connection, module installed and WORKING (real test:
                        create, read back and delete a temporary page), publishes nothing
  -c, --config FILE     Configuration file to read ALONE (otherwise: /etc/default/odoo-docs.conf,
                        then the personal file .odoo-docs.conf; UPPERCASE options: API_KEY, DB,
                        DOCS_DIR, LANGUAGE, LOGIN, ROOT, TARGET, URL)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --db NAME             Odoo database
  --docs-dir DIR        Folder of the documentation sources (default: /home/claude/rlq-admin-
                        tools/doc)
  --dry-run             Validate and show what would be created or updated, writing nothing (no
                        write test)
  -h, --help            show this help message and exit
  --lang LANG           Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --login USER          Odoo account owning the API key
  --menu                interactive menu of the common operations (dialog if installed; terminal
                        required)
  --output DIR          With --target markdown: folder receiving the Markdown files, one sub-
                        folder per language (default: ./odoo-docs-markdown)
  --report-err          Print at the end an error report to copy and paste (program, version,
                        server, failures, warnings)
  --root NAME           With --target wiki: root category of the wiki (default: nginx-tools)
  --target wiki|website|markdown
                        Where to write: wiki (pages of the document_page module, OCA knowledge),
                        website (website pages, /docs/<lang>/<page>) or markdown (Markdown files
                        in a folder, see --output; no Odoo connection)
  --theme N             Color theme: 0 = the colors of the terminal (default); 1 = dark
                        background; 2 = light background; 3 = dark background, high contrast; 4 =
                        light background, high contrast (THEME in the configuration file or in
                        app-default.conf)
  -v, --verbose         Show each external command run and each web request (on the error output)
  --version             show program's version number and exit
```
<!-- AIDE:FIN -->
