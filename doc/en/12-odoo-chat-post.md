# odoo-chat-post.py - Discuss alert channels and a restricted bot

Creates, through Odoo's external API (XML-RPC with an API key - no PostgreSQL access), the **channels and threads** of the team's alerts in Discuss, each with a first message explaining its purpose, and publishes alerts into them. The catalog is a JSON file (`doc/odoo-chat-post.catalogue.json`): security, e-mails, backups, updates, event day, plus one set of threads per event (`--event JPOL26` -> `JPOL26-Inscriptions`, `JPOL26-Sondages`).

```bash
odoo-chat-post.py --list                                         # catalog: present or absent
odoo-chat-post.py --create --dry-run --suggested                 # preview
odoo-chat-post.py --create --members you@example.org,tux-bot     # RESTRICTED: only these accounts see/are members
odoo-chat-post.py --post "Odoo-Erreurs/HTTP 5xx" --message "5xx burst at 14:02"
echo "text" | odoo-chat-post.py --post "Odoo-Erreurs/HTTP 5xx" --message -
```

* `--create` only creates what is missing; it never modifies an existing channel.
* Access: by default the group `base.group_user` (all internal users); `--members` makes it restricted to listed logins and **creates a restricted group** "Team alerts (odoo-chat-post)".

## The bot account

`--create-bot` creates an internal user with **no right other than writing in those channels**. On the first run it also creates its API key (one year if Odoo allows it, else 7 days) and writes `LOGIN` / `API_KEY` to `/etc/default/odoo-chat-post.conf` (mode 600, previous version backed up; repeat `--bot-config` for other programs' files). `--renew-key` issues a new key (the old one stays valid until it expires). Odoo cannot create API keys through the external API, so the program signs in with a web session and replays the "API key" wizard - if your Odoo version differs, create the key by hand in *Preferences -> Account security* and put it in the file.

## Options
<!-- AIDE:DEBUT -->
```text
usage: odoo-chat-post.py [--anonymize] [--api-url URL] [--bot-config FILE] [--bot-login LOGIN]
                         [--catalog FILE] [--changelog] [-c FILE] [--config-merge] [--create]
                         [--create-bot] [--db NAME] [--dry-run] [--event NAME] [--group XMLID]
                         [-h] [--lang LANG] [--list] [--login USER] [--members LOGINS] [--menu]
                         [--message TEXT] [--no-members] [--post CHANNEL/THREAD] [--renew-key]
                         [--report-err] [--suggested] [--theme N] [-v] [--version]

Creates in Odoo (Discuss) the team's alert channels and threads, with a first message giving the
reason for each, and publishes alerts in them.

options:
  --anonymize           Anonymizes what is displayed (IP addresses, emails, identifiers, tokens)
                        with stable pseudonyms; key ANONYMIZE
  --api-url URL         Odoo address (e.g. https://erp.example.org); URL key of the configuration
                        file
  --bot-config FILE     With --create-bot: file that receives the bot's LOGIN and API_KEY (mode
                        600, previous version backed up); repeatable; default: /etc/default/odoo-
                        chat-post.conf
  --bot-login LOGIN     With --create-bot: login of the bot account (default: tux-bot)
  --catalog FILE        Catalog of channels and threads (JSON) (default: doc/odoo-chat-
                        post.catalogue.json)
  --changelog           Show the change log
  -c, --config FILE     Configuration file to read ALONE (otherwise: /etc/default/odoo-chat-
                        post.conf, then the personal file .odoo-chat-post.conf; UPPERCASE options:
                        API_KEY, DB, EVENTS, GROUP, LANGUAGE, LOGIN, MEMBERS, NO_MEMBERS,
                        SUGGESTED, URL)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        of the current language), keeping the values set in the file read until
                        now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c:
                        that file only). Then exit
  --create              Creates the missing channels and threads, with their first message (never
                        modifies an existing channel)
  --create-bot          Creates the bot account (--bot-login): internal user with NO other right;
                        on the first run it also creates its API key (one year if Odoo allows it)
                        and writes it to --bot-config; an existing account is not modified
  --db NAME             Odoo database
  --dry-run             With --create: shows what would be created, without writing anything
  --event NAME          Event whose threads are created (e.g. JPOL26: JPOL26-Inscriptions,
                        JPOL26-Sondages); repeatable; EVENTS key; default: JPOL26
  --group XMLID         Group that sees the channels and becomes a member (default:
                        base.group_user, the internal users)
  -h, --help            show this help message and exit
  --lang LANG           Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --list                Lists the catalog channels and threads (present or absent), then exits
  --login USER          Odoo account that owns the API key
  --members LOGINS      RESTRICTED access: Odoo accounts (logins separated by commas) that see the
                        channels and are their members, and nobody else (e.g.
                        admin@example.org,tux-bot); key MEMBERS
  --menu                interactive menu of the common operations (dialog if installed; terminal
                        required)
  --message TEXT        With --post: the text to publish ("-": read standard input)
  --no-members          Do not add the group accounts as members of the new channels
  --post CHANNEL/THREAD
                        Publishes --message in this channel or thread (e.g. "Odoo-Erreurs/HTTP
                        5xx")
  --renew-key           With --create-bot: creates a NEW API key for an existing bot (the old one
                        stays valid until it expires)
  --report-err          Print at the end an error report to copy and paste (program, version,
                        server, failures, warnings)
  --suggested           Also includes the suggested catalog channels (security, emails, backups,
                        updates, event day)
  --theme N             Color theme: 0 = the colors of the terminal (default); 1 = dark
                        background; 2 = light background; 3 = dark background, high contrast; 4 =
                        light background, high contrast (THEME in the configuration file or in
                        app-default.conf)
  -v, --verbose         Show each external command run and each web request (on the error output)
  --version             show program's version number and exit
```
<!-- AIDE:FIN -->
