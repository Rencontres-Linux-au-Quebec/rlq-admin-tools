# system-hardening.sh - security updates, audit and file integrity of the system

Hardening of the operating system itself, wherever it runs: a **Proxmox VE 9 host** (Debian 13), a **virtual machine** (Ubuntu 20.04 and later, Debian 12 and later) or an **LXC container** (Debian 12 and later). [Fedora and RHEL](#fedora-and-rhel): since version 1.41. Like `nginx-hardening.sh`, it **only checks** by default; `--update` applies.

```bash
system-hardening.sh                  # check only, changes nothing
sudo system-hardening.sh --update    # apply (packages, configuration, rules, AIDE baseline, daily timer)
sudo system-hardening.sh --baseline-update   # after wanted changes (updates, new Odoo modules): new AIDE baseline
system-hardening.sh --notify         # the daily summary, now
sudo system-hardening.sh --rollback  # remove the files written by --update (packages stay)
```

## What it sets up

1. **unattended-upgrades**: the security updates of the distribution are applied every day (Debian Security, Ubuntu security and ESM). The lists of `50unattended-upgrades` are cleared first, so nothing else is upgraded by itself. **No automatic reboot** by default (`AUTOMATIC_REBOOT=no`): the reboot stops Odoo and the BigBlueButton meetings; the program says when a reboot is pending (`/var/run/reboot-required`, or a newer kernel installed than the one running). On a Proxmox host, only the Debian security updates are applied: the Proxmox packages are updated by hand (`apt full-upgrade`).
2. **auditd** (not in an LXC container, see below): rules tagged `rlq-*` - `rlq-sudo` (sudoers), `rlq-sudo-exec` (each `sudo` run by a real user), `rlq-ssh-keys` (`.ssh` of root and of each user), `rlq-sshd`, `rlq-cron`, `rlq-identity` (passwd, shadow, group), `rlq-pam`, `rlq-preload` (`/etc/ld.so.preload`), `rlq-systemd` (units), `rlq-apt` (package sources). Rather than all of `/etc` (thousands of harmless changes), the sensitive parts are watched; AIDE covers the integrity of the whole `/etc`. To read the events: `ausearch -k rlq-ssh-keys -i`.
3. **AIDE**: file integrity. The folders that change all the time are excluded (logs, caches, PostgreSQL, Docker, BigBlueButton recordings, Odoo filestore and the `data_dir` of each Odoo configuration found, Proxmox storage and `/etc/pve`, the git object stores `.git/objects` under `/opt` and `/home`: packs of several GB, while the checked-out files, `.git/config` and `.git/hooks` stay watched); `AIDE_EXCLUDE` adds others. When the exclusions change, `--update` creates the baseline again (read the last AIDE report first). The baseline is created once (5 to 30 minutes), then checked every day by the distribution (`dailyaidecheck.timer` or `/etc/cron.daily/aide`).
4. **Daily summary by e-mail**: `system-hardening-notify.timer` runs `--notify` every day (`NOTIFY_TIME`, 07:30 by default). The mail goes through the mail settings of the suite (`/etc/default/nginx-tools-mail.conf`, set up by `nginx-hardening.sh --update --mail-setup`): no local mail server is needed. A mail is sent only when something needs attention (security updates installed, reboot pending, AIDE differences, sensitive audit events), or every day with `NOTIFY_ALWAYS=yes`.
   - **Mail of root** (1.38, step 4 bis): cron, chkrootkit or apt write to `root`, a mailbox that nobody reads. On a Proxmox host, `--update` gives the address `MAIL_TO` of the suite (or `ROOT_MAIL_TO`) to `root@pam`, only when it is empty. Elsewhere, the daily summary carries the new messages of that mailbox; when Postfix refuses its own name, `--update` adds it to `mydestination`. YunoHost already delivers them.

### Report of the day and new baseline (1.30)

AIDE always compares with its baseline: the same change comes back every day, among tens of thousands of lines. After each daily check, `--integrity-refresh` (run after `dailyaidecheck.service`, or by `/etc/cron.daily` without this timer) does two things:

1. **Report of the day**: only what is new since the previous check. The system files (`/etc`, `/usr`, `/boot`, `/root`...) are sorted: explained by an update (same content as in the package), not verifiable (removed or regenerated during an update), or **to check**. Read it: `sudo system-hardening.sh --integrity-report`.
2. **New baseline**, only when packages were updated since the baseline: the database that this check just wrote is put in place, no file is read again. An update of the morning is therefore taken in the next night, after being shown once.

Before accepting, the complete list is kept 180 days in `/var/lib/system-hardening/aide-accepted-DATE.txt`, and the old database as `.previous`. A file to check is accepted too: it does not come back the next day, so read it the same day. `AIDE_REBASE_AFTER_UPDATE=no` keeps the baseline.

### Checksums of AIDE (1.1)

The distribution sets `Checksums = H` in `/etc/aide/aide.conf`: every checksum compiled in AIDE (md5, sha1, sha256, sha512, rmd160, tiger, whirlpool, gost...) is computed for every file, several times the processor time of one, for no real gain: **SHA-512 alone is enough** to detect a changed file. `--update` sets `Checksums = sha512` (key `AIDE_CHECKSUMS`; `keep` leaves the distribution value). The line is changed where it is, because the groups of `aide.conf` (`Full`, `VarFile`...) take the value of `Checksums` when they are defined: a new definition in `aide.conf.d` would change nothing. The old line is kept in a comment just above it, and `--rollback` puts it back. The baseline is then created again (the old one, kept as `aide.db.previous`, holds the old checksums: every file would be reported as changed): read the last AIDE report first.

## LXC containers and the Proxmox host

The kernel audit cannot run in an unprivileged LXC container: the kernel belongs to the host. In a container, the program sets up unattended-upgrades, AIDE and the daily summary, and says that the audit is done on the host. On the **Proxmox host**, `--update` also writes watches for the sensitive files of each **running** container (seen in `/var/lib/lxc/ID/rootfs`): sudoers, `.ssh`, cron, passwd, shadow, sshd. After a container is restarted, run `--update` again on the host so that the watches follow its new mount (`AUDIT_WATCH_CONTAINERS=no` to leave the containers out).

## Fedora and RHEL

Since version 1.41, `--update` accepts **Fedora 42 and later**, and **RHEL, Rocky, AlmaLinux, CentOS Stream and Oracle Linux 9 and later**. Not the read-only systems (Silverblue).

> **Try it on a test machine first**, with a snapshot and access to the console: this part was only checked on simulated systems.

| Step | What differs from Debian |
|---|---|
| Security updates | `dnf-automatic` (`/etc/dnf/automatic.conf`, a copy is kept for `--rollback`) |
| auditd | Fedora turns the audit off by default (rule `task,never`): the program turns it on; restart afterwards |
| AIDE | Exclusions in a block at the end of `/etc/aide.conf`; daily check by `rlq-aide-check.timer` around 04:15 |
| Firewall | Virtual or physical machine: **never changed**, only checked. Container: `firewalld`, ports SSH, 80 and 443 opened before it starts, stopped when one of them stays closed |
| fail2ban | Container only; jail `sshd` enabled. On RHEL, enable EPEL first |
| `--ipv6-drop`, `--ipv6-accept` | Not offered: `firewalld` already filters IPv6 |

Suggested trial:

```bash
sudo system-hardening.sh --check       # the state before
sudo system-hardening.sh --update      # AIDE reads every file: 5 to 30 minutes
sudo system-hardening.sh --check
sudo systemctl start rlq-aide-check.service ; journalctl -u rlq-aide-check -n 30
sudo system-hardening.sh --rollback    # goes back (the packages stay)
```

## Services that listen on the network (1.24)

Step 9 lists the ports that listen outside the machine. Two cases are reported:

- **rpcbind** (port 111) is only needed by NFS. Without any NFS mount, export or storage, `--update` proposes to stop it (`--disable-services rpcbind`, or `DISABLE_SERVICES=rpcbind`).
- **PCP** (`dstat`, ports 4330 and 44321 to 44323) accepts other machines by default, for remote monitoring. `--update` proposes to limit it to this machine (`--pcp-local`, or `PCP_LOCAL=yes`): `dstat` keeps working. `pmproxy`, which only serves other machines and web pages, is then stopped and disabled (1.33); on a Proxmox host, it failed again and again (`pmproxy won't die!`) because of the `pmproxy` of the containers. To keep it: `systemctl enable --now pmproxy`, the next `--update` leave it alone.

`--disable-services` accepts other services, separated by commas, but refuses those the server needs (SSH, nginx, PostgreSQL, Odoo, BigBlueButton, fail2ban, systemd...). `--rollback` enables the services again and removes the PCP setting.

## Glances on the Proxmox host (1.32)

Only on a Proxmox host where Glances is installed. `--update` installs the recording of its events ([glances-events.py](38-glances-events.md)), taken in the daily file, then stops and disables the service `glances` of Debian, which records nothing. The command `glances` works as before.

The service `glances` stays when the recording does not start, or when you changed it (web server, listening on the network). `GLANCES_EVENTS=no` leaves everything as it is. `--rollback` puts the service of Debian back and removes the recording; the history is kept.

## Your Tailscale devices never banned (1.26)

On a machine that has the interface `tailscale0`, `--update` adds to the white list `/etc/default/nginx-tools-white-list.conf` the address of each device that has the same owner as this machine (`tailscale status`), one per line, never the whole range `100.64.0.0/10`. A shared or tagged device, or one of another person, is shown, and you add it yourself if you trust it.

The owner is the account used to connect the device to Tailscale. A tagged server (`tag:...`) no longer has one: write your account in `TAILSCALE_OWNER` (1.29), for example `TAILSCALE_OWNER=name@example.com`. The name alone, without `@`, is accepted when it matches a single account of the network. The devices of other accounts are never added.

Without nginx (Proxmox host), `--update` also gives the whole white list to fail2ban (`ignoreip`) and unbans its addresses. With nginx, `nginx-hardening.sh --update` does it.

The white list also opens the DEV and LAB sites to these devices. Remove a lost device, or one taken out of Tailscale, from the list by hand. `TAILSCALE_WHITE_LIST=no` adds nothing.

## Tailscale of each container and virtual machine (1.28)

Step 11 checks Tailscale on the machine and, run as root on the Proxmox host, in each running container and virtual machine (`pct exec`, QEMU agent). It changes nothing.

- **`[FAIL]`**: service stopped, machine not connected or not approved, key expired.
- **`[ATTN]`**: no start with the machine, key that expires in 30 days or less, incoming connections refused (`shields-up`), routes accepted or advertised, traffic that leaves through another machine, warnings of Tailscale.
- **`[INFO]`**: tags, SSH of Tailscale, machines without Tailscale or stopped.

`TAILSCALE_GUESTS=102,105` names the machines that must have it: its absence becomes an `[ATTN]`, with the commands to install it.

**Before inviting volunteers**: the firewall of the machine lets in all that comes through Tailscale. Only the access rules of Tailscale decide who reaches which port, and the initial rule allows everything to everyone. The program cannot read them. Give a tag to each server, a group to the volunteers, then replace the initial rule, for instance:

```json
{
  "groups": {"group:admins": ["admin@example.com"], "group:odoo": ["alice@example.com"]},
  "tagOwners": {"tag:odoo-dev": ["group:admins"]},
  "grants": [
    {"src": ["group:admins"], "dst": ["*"], "ip": ["*"]},
    {"src": ["group:odoo"], "dst": ["tag:odoo-dev"], "ip": ["tcp:22", "tcp:443"]}
  ]
}
```

Write the real SSH port of the server instead of 22. A tagged server has no owner any more: step 10 can then no longer recognize your devices, to be written in the white list by hand.

## Old SSH keys (1.34)

A key copied from an old server, or kept after a computer is gone, still opens an account. Step 13 reads the `authorized_keys` files of every account of the machine (root, `/home`, and those whose folder is elsewhere, such as `odoo` or `postgres`), and reports the keys that are revoked, duplicate, too weak, or a copy of the key of the machine itself.

```bash
sudo ./system-hardening.sh --clean-ssh-keys
```

This command lists each key with its last login, then asks one question for each old key. Nothing is removed without the answer `y`. "No login" only covers the period kept by the journal, shown first: a spare key may never have been used.

To remove a key from several servers, write it in `/etc/default/system-hardening.conf` of each one: `--update` removes it without a question.

```text
SSH_KEYS_REVOKED=SHA256:fingerprint account@old-server
```

Never removed: the last key of an account, those of the collect account, and, on a Proxmox host, the `root` key of the machine and those of the nodes of its cluster, which Proxmox VE writes itself. A copy of the file is kept in `/var/lib/system-hardening/ssh-keys`. `--rollback` does not put a removed key back.

### Added keys (1.35)

The first `--update` keeps the list of the keys present: this is the reference (`/var/lib/system-hardening/ssh-keys-known.txt`). From then on, a key that is not in this list is reported at each run, with its last use, until somebody recognizes it with `--clean-ssh-keys`. `--update` never accepts it by itself. A known key added to another account is an added key too. Read the list before the first `--update`: everything present at that time becomes the reference.

## Reputation of the addresses of the server (1.45)

```bash
system-hardening.sh --dns-block-check 192.0.2.10,192.0.2.11
```

Asks Spamhaus ZEN and Barracuda whether these IPv4 addresses are listed. Nothing is changed or banned. Exit code 1 when an address is listed.

Each list is tested first: `127.0.0.2` must be listed and `127.0.0.1` must not be (RFC 5782). Otherwise the list gives no verdict. So a resolver that blocks the list, a failure or a timeout is never shown as "not listed".

Spamhaus refuses the public resolvers, and some hosting providers block these lists. Solution: a local resolver (`apt install unbound`), then `DNS_BLOCK_RESOLVER=127.0.0.1` in the configuration. Barracuda can ask for the address of the resolver to be registered on its site. SORBS has been closed since June 2024.

## Files written

Only files of its own, removed by `--rollback`, and the `Checksums` line of `/etc/aide/aide.conf` (old line kept in a comment, put back by `--rollback`): `/etc/apt/apt.conf.d/52rlq-unattended-upgrades`, `/etc/audit/rules.d/60-rlq-hardening.rules`, `/etc/aide/aide.conf.d/99_rlq_exclusions`, `/etc/systemd/system/system-hardening-notify.service` and `.timer`. No other file of the distribution is modified. The packages (`unattended-upgrades`, `auditd`, `aide`) and the AIDE database stay after `--rollback`.

> **Warning**: `--collect-account` gives the collect account a `sudo` without password (`NOPASSWD: ALL`). Its only lock is the SSH key of that account: whoever holds this key gets root without password on the VM. Give this key only to the collection by `collect-all-advise.sh`, protect it like root access, and remove it as soon as the collection is no longer needed.

## Options
<!-- AIDE:DEBUT -->
```text
Usage: system-hardening.sh [OPTION]...
System hardening: automatic security updates (unattended-upgrades), audit (auditd), file integrity (AIDE).
Without --update, it only checks and changes nothing. Proxmox VE 9 host, Ubuntu 20.04+ or Debian 12+ VM, Debian 12+ LXC container, Fedora 42+, RHEL and derivatives 9+.

Options (sorted alphabetically):
  --baseline-update    accept the current files as the new AIDE baseline (after wanted changes)
  --changelog          change log of this program
  --check              check only (default)
  --clean-ssh-keys     list the SSH keys of the accounts with their last login, then ask, for each old key, whether to remove it (root, on a terminal)
  --collect-account NAME collect account (collect-all-advise.sh) on a VM: key only, sudo without password; with --collect-key
  --collect-key FILE   public key file of this account (one line: ssh-ed25519 AAAA... comment)
  --color WHEN         colors: auto = on a terminal only (default); always = also in a pipe or a file (--color always | less -R); never = none (key COLOR)
  -c, --config FILE    this configuration file ONLY (default: /etc/default/system-hardening.conf, then ~/.system-hardening.conf)
  --config-merge       rewrite the configuration file from the NEW default configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then exit
  --disable-services NAMES with --update: stop and disable these unused services, separated by commas (e.g. rpcbind); --rollback enables them again
  -h, --help           show this help and exit
  --integrity-refresh  after the daily check of AIDE (used by its timer): keep the report, then a new baseline when packages were updated
  --integrity-report   what is new since the previous check of AIDE, and the changes that no package update explains
  --ipv6-accept        open incoming IPv6 traffic (INPUT policy ACCEPT) and remove the rules of --ipv6-drop
  --ipv6-drop          block incoming IPv6 traffic (INPUT policy DROP); lo, replies, ICMPv6, tailscale0 and SSH stay open
  --lang LANG          language of the messages: fr or en
  --menu               menu of the usual operations (dialog if installed)
  --notify             daily summary: printed, and sent by e-mail when something needs attention (used by the timer)
  --pcp-local          with --update: PCP (pmcd, pmproxy, pmlogger) listens on this machine only; dstat keeps working
  --report-err         error report to copy and paste at the end
  --rollback           remove the files written by --update (packages stay installed)
  --sudo-admins NAMES  accounts with full root (--sudo-roles), separated by commas; replaces SUDO_ADMINS of the configuration; empty: none
  --sudo-roles         sudo roles of the volunteers (rlq-logs, rlq-ban, ...): check; with --update, install the groups and /etc/sudoers.d/rlq-* (password kept 10 min; SUDO_ADMINS: full root, SUDO_ADMIN_MINUTES)
  --theme N            color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (THEME in the configuration)
  --update             apply: packages, configuration, audit rules, AIDE baseline, daily timer, container firewall, fail2ban (root)
  -v, --verbose        print each system command
  --version            show the version and exit
  --yes                with --update: confirms --ipv6-drop / --ipv6-accept and the container firewall without asking

Configuration (keys, one per line; template: doc/en/system-hardening.conf.example):
  LANGUAGE=auto
  VERBOSE=no
  UNATTENDED_UPGRADES=yes
  AUTOMATIC_REBOOT=no
  AUTOMATIC_REBOOT_TIME=03:30
  AUDITD=yes
  AUDIT_WATCH_CONTAINERS=yes
  AIDE=yes
  AIDE_CHECKSUMS=sha512
  AIDE_EXCLUDE=
  AIDE_REBASE_AFTER_UPDATE=yes
  DISABLE_SERVICES=
  FAIL2BAN=yes
  FIREWALL=yes
  GLANCES_EVENTS=yes
  NOTIFY=yes
  NOTIFY_TIME=07:30
  NOTIFY_ALWAYS=no
  PCP_LOCAL=no
  ROOT_MAIL_TO=
  SSH_KEYS_REVOKED=
  SUDO_ADMINS=
  SUDO_ADMIN_MINUTES=15
  TAILSCALE_GUESTS=
  TAILSCALE_OWNER=
  TAILSCALE_WHITE_LIST=yes
```
<!-- AIDE:FIN -->
