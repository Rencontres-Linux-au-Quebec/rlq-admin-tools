# Who must be root, and what the suite touches

Rule: a program that **modifies** the system (firewall, services, `/etc` files, databases) or that can read nothing useful without root **refuses at the very start** (before any work; `--help`, `--version`, `--changelog` excepted). A reader program works without root but prints "Limited rights (not root): ..." naming what will be incomplete.

PostgreSQL is read through the `postgres` account (`runuser`): anything involving Odoo databases (modules, accounts, registrations, e-mails) requires root.

| Program | Ordinary user | Root required |
|---|---|---|
| `zip-versions.py` | fully | never |
| `odoo-warmup.py` | yes (HTTP) | only to write `/etc/default/odoo-warmup-pages.conf` (else a personal file) |
| `odoo-chat-post.py` | fully (external API + key) | never; only to read `/etc/default/odoo-chat-post.conf` (API key, mode 600) |
| `app-health-check.py` | partly; when its configuration is unreadable (600 root), the values detected now are used (2.34) | `nginx -t`, PostgreSQL, fail2ban, protected logs; `--create-config` in `/etc/default` |
| `app-log-check.py`, `app-log-live.py` | partly | PostgreSQL (modules, users), fail2ban, firewall, `nginx -T`, bans |
| `web-monitor.py` | reading: `--summary`, `--list-users`, `--status`, `--dry-run`, `--unban-check`; a plain pass becomes `--dry-run` (2.88) | timers, `--apply`, bans, recorded passes |
| `nginx-log-audit.sh` | reading | `--ban`, `--unban`, `--export-bans`, `--import-bans` |
| `nginx-hardening.sh` | `--check` | `--update` (refused before the lock) |
| `odoo-update-module.sh` | `--dry-run` | real update |
| `odoo-backup.sh` | `--dry-run`, or already the PostgreSQL account | backup, timers |
| `db-anonymize.py` | `--input` of a readable archive, without the import test | reading a database (`pg_dump`), import test in a temporary database |
| `sync-crowdsec-blocklist.sh` | `--dry-run`, `--status` without the content of the ipsets and of the firewall (1.32) | sync, content of the status, cron, uninstall, ufw hook |
| `odoo-mail-retry.py` | when sudoers allows `sudo -n -u postgres` (1.20) | otherwise always |

## Security properties

* Configuration files are parsed, never executed; unknown keys are ignored.
* Passwords are never passed as options and never printed (`--report-err` masks secrets).
* Files containing secrets are created with mode 600 and previous versions are backed up.
* PostgreSQL reads use a read-only transaction (`default_transaction_read_only=on`); the one write (mail resend) is guarded and logged.
* `--anonymize` (see *Overview*) makes any output safe to share.
* **Ctrl+C always asks before stopping**, in every program, and is answered at once even during a long command (`timeout --foreground`, `run_interruptible`); when one program runs another, only the one in front asks.
* The IP cache holds personal data: mode 600, purged after 180 days.

## Sudo roles of the volunteers (system-hardening.sh --sudo-roles)

`system-hardening.sh --update --sudo-roles` creates one group and one `/etc/sudoers.d/rlq-*` rule per role. The password is asked, then kept 10 minutes (`timestamp_timeout=10`). Every root action goes through `/opt/rlq-admin-tools/rlq-role-run.sh` (nothing is copied to `/usr/local`), which fixes the options and checks the IP address and the reason: a rule on `nginx-log-audit.sh --ban *` would let a volunteer add `--config` or `--export-bans`, so become root.

| Role (group) | What it allows |
|---|---|
| `rlq-logs` | `app-log-live.py`: read-only commands without password (`ufw status`, `iptables -S INPUT`, `nft list ruleset`, `fail2ban-client status`); also add `adm` and `systemd-journal` |
| `rlq-ban` | `sudo rlq-role-run.sh ban IP REASON`, `unban IP REASON`, `investigate IP`, `ban-history` |
| `rlq-check-hardening` | `hardening-check`, `linux-check` (checks only) |
| `rlq-upd-hardening` | `hardening-update` (nginx-hardening.sh --update) |
| `rlq-upd-linux` | `linux-update` (system-hardening.sh --update) |
| `rlq-rollback` | `hardening-rollback`, `linux-rollback` |
| `rlq-admin-all` | everything (full root): the administrator only |
| accounts of `SUDO_ADMINS` (no group) | everything (full root); password asked, then kept `SUDO_ADMIN_MINUTES` (15 minutes); keys of `/etc/default/system-hardening.conf` |

Add a volunteer: `usermod -aG rlq-logs,adm,systemd-journal NAME`, then a role: `usermod -aG rlq-ban NAME`. The tools folder must belong to root, not writable by the group or others: `--update --sudo-roles` fixes it. Never give it back to an ordinary account: that account would become root. Each action is logged (`logger -t rlq-role-run`, and the sudo log).
