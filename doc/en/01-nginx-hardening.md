# nginx-hardening.sh - server audit and installation

Audits (default) or installs/repairs (`--update`) the server's baseline in numbered steps. Nothing is changed without `--update`; every file it modifies is backed up first. Runs for the Odoo profile and the BigBlueButton profile (`--app odoo|bbb`, auto-detected otherwise; the audit says "not applicable" where a step does not fit the application).

```bash
./nginx-hardening.sh --check --app odoo          # read-only audit
./nginx-hardening.sh --update                    # apply (root; asks a few questions the first time)
./nginx-hardening.sh --update --rename-to new.example.org   # DNS name change + new Let's Encrypt certificate
./nginx-hardening.sh --update --yes              # without a terminal (host-perf-audit.py --guest-run): steps 0f and 9b bis applied without asking
```

## Steps

| Step | Subject |
|---|---|
| 0 | required programs (`ss`, `curl`, `logrotate`, `fail2ban`, `iptables-persistent`) |
| 0a | nginx before the changes (`nginx -t`, service) |
| 0b | time zone (`--timezone`) |
| 0c | nginx cache directories (`proxy_cache_path`) |
| 0d | e-mail of the programs: `msmtp`, SMTP relay asked once, password asked separately and never an option (`--mail-*`) |
| 0e | DNS name change in nginx and Let's Encrypt (`--rename-from/--rename-to`) |
| 1 | ACME directory `/var/www/letsencrypt` |
| 2 | catch-all log (sensor for requests to unknown host names) |
| 3 | maintenance page |
| 4 | Odoo listening interface and nginx upstreams: the upstream port must be Odoo's; checks the websocket (live chat) upstream, `proxy_http_version`, `proxy_read_timeout`; upstreams of another Odoo version are neither checked nor changed; 2.89: on an Odoo server, `--update` sets the `worker_connections` of nginx to 2048 (`WORKER_CONNECTIONS`, `events` block of nginx.conf: each websocket of the chat takes 2 connections) and adds `worker_rlimit_nofile` when missing; copy first, `nginx -t`, reload without cutting anyone; 2.91: checks what nginx writes to the disk: buffers of the responses (`proxy_buffers`, 1 MB recommended), temporary files and cache in memory (`/dev/shm`), cache of the images of Odoo (`/web/image`: only those Odoo declares public) |
| 5 | firewall: Odoo's HTTP/gevent ports blocked from outside |
| 6 | memory-limit suggestion: the available RAM (at least 15 % kept for PostgreSQL and the system, 10 % margin) shared by the workers, the cron threads (`max_cron_threads`, `--cron-threads`) and the gevent process (2.82). 2.85: Odoo compares its limits with the **virtual** memory; the suggested limit is the RAM share plus the virtual memory without RAM measured on the workers (about 400 MB), and `limit_memory_soft` never goes below 1024 MB nor below 1.5 × a worker at rest (fewer workers are suggested instead). A current limit under a worker at rest is a failure: the workers are recycled as soon as they start, in a loop. 2.86: check of the limits of the gevent process of the live chat (`limit_memory_soft_gevent` 2147483648, `limit_memory_hard_gevent` 2684354560 recommended: without them it takes the limit of the workers and restarts when many people chat, which cuts every discussion); when the RAM is short, the memory to add to keep the workers at 1536 MB (hard limit), and a warning when less than 15 % of the memory is available. Same calculation as the memory risk of app-log-live.py |
| 7 | Odoo systemd unit and `run.sh` audit |
| 8 | `odoo.conf` audit (`list_db`, `admin_passwd`, proxy mode, limits...); 2.87: the file read the way Odoo reads it (`apps/_odoo_conf_check.py`): a comment after a value (`limit_memory_soft_gevent = 2147483648 # 2048 MB`) stays IN the value and Odoo no longer starts; also key given twice, value of the wrong type, keys unknown to Odoo and parsing by the Odoo of the server. Check alone: `python3 apps/_odoo_conf_check.py /opt/odoo/erplibre/config.conf` |
| 9 | fail2ban jails: catch-all sensor, `odoo-auth` (login failures read from Odoo's journal), `nginx-blocked-probes` (5 nginx refusals in 10 minutes -> 24 h ban); YunoHost (2.164): an empty style sheet per domain for the portal (`/usr/share/yunohost/portal/customassets/<domain>.custom.css`), without which every page of the portal writes a 404 error in the nginx error log |
| 10 | HSTS actually sent by each HTTPS name (read from `nginx -T`) |
| 11 | log retention (`--log-retention-months`, 1-24, default 6); persistent systemd journal (`JOURNAL_PERSISTENT`, 2.83): the reasons why Odoo stopped survive a reboot |
| 12 | address lists -> nginx snippets (`team-ips-geo.conf`, `team-ips-allow.conf`, `shared-ips-geo.conf`); nginx is reloaded when the snippets are newer than the loaded configuration |
| 13 | alert e-mail: relay, MX, SPF, DMARC, DKIM |
| 14 | `geoip-bin` / `geoip-database` for local country lookup |
| 15 | `app-log-live.py --chime` in byobu/tmux |
| 16 | calls of Odoo to its own public name (User-Agent python-requests) |
| 17 | PostgreSQL (2.83, `PG_LOGGING`, `PG_SLOW_MS`): queries longer than 2 s, lock waits, autovacuum and temporary files written to the PostgreSQL log (file `conf.d/90-nginx-hardening-logging.conf`, reloaded without restart; the text of the slow queries is in it); `shared_buffers` left at 128 MB is reported; 2.91 (`PG_TUNING`): memory and checkpoints raised for the memory of the server for less disk access (`shared_buffers` RAM/10, 4 GB at most; `effective_cache_size` RAM/2; `work_mem`; `maintenance_work_mem`; `checkpoint_timeout` 30 min; `max_wal_size` 4 GB; `wal_compression`; on ZFS, `wal_recycle` and `wal_init_zero` off) in `conf.d/91-nginx-hardening-memory.conf`; a value is only raised; `shared_buffers` needs a restart of PostgreSQL (question on a terminal) |

## Notes for administrators

* **State file.** `/etc/default/nginx-hardening.conf` is a *state* file written by the program (asked answers, generated markers) - do not hand-edit.
* **Never `return` at server level** in redirect-only blocks: put the redirect in `location /` and include `snippets/securite-commune.conf`, otherwise the redirect precedes the deny rules.
* **Client addresses** come from `$remote_addr`, never `X-Forwarded-For`. Site logs use the `combined_host` format; nginx refusals go to `/var/log/nginx/blocked-probes.log` so that fail2ban's `nginx-blocked-probes` jail can read them. On YunoHost and BigBlueButton (2.183), the probes sent to the IP address or to an unknown name (default server of nginx) are written there too: `conf.d/zz-nginx-hardening-default-server.conf`. On the domains of YunoHost (2.188), a probe that comes from a shared relay (`104.28.0.0/16`: Cloudflare WARP, iCloud Private Relay) is closed without an answer (444); the other requests of these addresses are served as usual, and none is banned.
* **BigBlueButton.** Security rules go into one file of ours (`/etc/bigbluebutton/nginx/zz-nginx-hardening-security.nginx`); only one setting is added to a BBB file, the access log written by blocks (`buffer=`), which `bbb-install.sh` erases. HAProxy terminates TLS there, so HSTS uses `http-after-response`. There is deliberately no catch-all sensor on BBB. Run `--update` again after every BBB upgrade: see [Upgrading BigBlueButton](39-bbb-upgrade.md).
* **Privileges.** `--check` works as a normal user with an incomplete picture; `--update` is refused immediately without root, before taking the lock.

## Options
<!-- AIDE:DEBUT -->
```text
Usage: nginx-hardening.sh [OPTION]...
Initial setup and audit of the server (nginx, firewall, Odoo, fail2ban, logs, e-mail). By default (without --update):
check only, nothing is changed.

Options (in alphabetical order):
  --anonymize                  anonymizes what is displayed (IP addresses, emails, identifiers, tokens) with stable pseudonyms; key ANONYMIZE
  --app NAME                   application behind nginx (profile apps/NAME.conf: odoo, bbb…); detected by default
  --backup NAME                with --rollback: backup to restore (default: the most recent; list: ls /var/backups/nginx-hardening/archives)
  --badrequests-gate           with --update: the nginx-badrequests jail bans through nginx-log-audit.sh (action nginx-gate-ban), never directly (.bak copy first, fail2ban check); key BADREQUESTS_GATE
  --cdn NAME                   CDN in front of the sites: none (default) or cloudflare (real address of the visitor from CF-Connecting-IP)
  --changelog                  show the change log
  --check                      check only (default behaviour)
  -c, --config FILE            configuration file to read ALONE (default: /etc/default/nginx-hardening.conf then ~/.nginx-hardening.conf)
  --config-merge               rewrite the configuration file from the NEW default configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then exit
  --cron-threads N             cron threads of Odoo (max_cron_threads) for the memory-limit suggestion of step 6 (default: odoo.conf or run.sh, otherwise 2)
  --disable-ipv6               disable IPv6 (sysctl, ufw IPV6=no, nginx [::] listens removed) according to the application; refused if IPv6 is in use; with --update; --yes without question
  --disable-nfs                stop rpcbind (only NFS needs it); refused if an NFS mount is active; with --update; --yes without question
  --disable-uri CHEMIN         refuses (404) this path in the Odoo site, all languages (e.g. /shop): file snippets/uri-desactivees.conf; repeatable
  --dns-refresh                resolve the DNS names of the white list (dynamic addresses); --update only when an address changed (cron every 15 min)
  --enable-ipv6                enable IPv6 again (undoes --disable-ipv6: sysctl, ufw IPV6=yes, nginx files restored); with --update; --yes without question
  --enable-nfs                 put rpcbind back in service (undoes --disable-nfs); with --update; --yes without question
  --enable-uri CHEMIN          restores a path refused by --disable-uri; repeatable
  -h, --help                   show this help and exit
  --ipv6-accept               open the incoming IPv6 traffic again (undoes --ipv6-drop); with --update; --yes without question
  --ipv6-drop                  block the incoming IPv6 traffic from outside (lo stays open, IPv6 fragments dropped before conntrack); refused if an IPv6 SSH session is open; with --update; --yes without question
  --lang LANG                  display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)
  --log-retention-months N     log retention targeted by step 11 (1 to 24 months, default: 6)
  --mail-from ADDRESS          sender of the suite's emails (default: the relay user name)
  --mail-host HOST             SMTP relay for the Python and Bash programs' emails (step 0d; asked the first time with --update)
  --mail-port PORT             SMTP relay port (default: 587)
  --mail-security MODE         encryption: starttls (default), ssl or none
  --mail-setup                 ask the email configuration again (with --update)
  --mail-to ADDRESS            recipient of the suite's emails (alerts, reports)
  --mail-user NAME             SMTP relay user name (the password is asked for, never passed as an option)
  --menu                       interactive menu of the common operations (dialog if installed; terminal required)
  --odoo-conf FILE            Odoo configuration (default: first file found among --odoo-conf-paths)
  --odoo-conf-paths LIST       paths (space-separated; * patterns allowed) where to look for the Odoo configuration (default: /etc/odoo/odoo-linux_meetup.conf
                               /opt/odoo/erplibre/config.conf /etc/odoo/*.conf…)
  --odoo-gevent-port PORT      Odoo gevent (websocket) port to check (default: the one in the Odoo configuration)
  --odoo-http-port PORT        Odoo HTTP port to check (default: the one in the Odoo configuration)
  --odoo-list-db-off           with --update: list_db = False in the Odoo configuration (.bak copy first, read check); restart Odoo afterwards; key ODOO_LIST_DB_OFF
  --odoo-preload-statics       with --update: the main process of Odoo lists the static folders once, before its workers (module rlq_preload_statics); key ODOO_PRELOAD_STATICS
  --odoo-service NAME         Odoo systemd unit (default: detected)
  --odoo-trim-addons-path      with --update: addons_path reduced to the folders that hold an installed module (.bak copy before); key ODOO_TRIM_ADDONS_PATH
  --rename-from NAME           old public DNS name to replace in nginx (step 0e; with --rename-to and --update)
  --rename-to NAME             new public DNS name: nginx and the Let's Encrypt certificate are redone for this name (without --rename-from, the old name is looked up in nginx)
  --report-err                 print at the end an error report to copy and paste (program, version, server,
                               failures, warnings); disables colours and interactive questions
  --revert-base                remove the files installed by this program (journal) and put their copies back; on YunoHost, runs "yunohost tools regen-conf nginx" again; confirmation, unless --yes
  --rollback                   restores the most recent backup (or --backup NAME) of the nginx and fail2ban configuration, after confirmation
  --test-rules                 tests the nginx rules with curl requests (read only): expected refusals and pages served, exit 1 if a case fails
  --theme N                    color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (THEME in the configuration)
  --timezone ZONE              server time zone (default: America/Montreal, asked the first time; none = leave untouched)
  --update                     install or update what is missing (modified files are backed up)
  -v, --verbose                show every command run
  --version                    show the version and exit
  --workers N                  number of workers for the memory-limit suggestion (step 6)
  --yes                        with --rollback, --disable-uri, --enable-uri or --update: apply without asking (--update: generic nginx configuration, step 0f, and filter nginx-sqli, step 9b bis; backup and back to the previous state if nginx -t or fail2ban refuse)
```
<!-- AIDE:FIN -->
